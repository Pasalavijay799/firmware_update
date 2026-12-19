#!/usr/bin/env python3
"""Build a PRJ007 OTA from a portable kit on x86-64 Linux or WSL. No flash or upload."""
import argparse
import hashlib
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile

WIN = Path(__file__).resolve().parent
EXP = WIN / "builds"
TOOL = WIN / "lzma"
DECODER = WIN / "jzlzma_decompress.py"
BASE = WIN / "rootfs_camera.cpio"
V1_SHA = "fa95d289947936f19694b7f2d62a1d14c51d7943d185e674a513881341dae74e"
OLD_APP_SHA = "9dca8e5a6ebe31c5841676c00c72f09d9d1cc47575199bf2d45af7282784d3ab"
TOOL_SHA = "493b4af783f7e75a2ab58d2076b34a2b3e0b0f0208b8c827e84f001e3a35c854"
TARGET = b"app/t32_ext_bin"
ROOT = "rootfs_camera.cpio.jzlzma"
OTA = "wt_image.tar_20260429191704.gz"
OTHER = {"boot.bin": 248012, "tag.bin": 454656, "uImage.jzlzma": 2775621,
         "FERMION_IOE_QCLI_DEMO.bin": 1241488}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align4(n):
    return (n + 3) & ~3


def locate(data, index=None):
    """Return newc header, payload start, payload end, and end of trailer."""
    pos = 0
    match = None
    while True:
        h = data[pos:pos + 110]
        check(len(h) == 110 and h[:6] == b"070701", f"Expected newc at offset {pos:#x}")
        f = [int(h[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, links, size, namesz = f[1], f[4], f[6], f[11]
        endname = pos + 110 + namesz
        check(namesz > 0 and data[endname-1:endname] == b"\0", "Invalid newc name")
        name = data[pos+110:endname-1]
        start = align4(endname)
        end = start + size
        check(align4(end) <= len(data), "Truncated newc entry")
        if index is not None:
            key = name[2:] if name.startswith(b"./") else name
            check(key not in index, "Duplicate CPIO name")
            index[key] = (pos, start, end, f)
        if name == b"TRAILER!!!":
            check(not any(data[align4(end):]), "Unexpected data after CPIO trailer")
            check(match is not None, "No app/t32_ext_bin in base CPIO")
            return (*match, align4(end))
        if name in (TARGET, b"./" + TARGET):
            check(match is None and stat.S_ISREG(mode) and mode & 0o111 and links == 1,
                  "Expected one regular, executable, non-hardlinked app/t32_ext_bin")
            match = (pos, start, end)
        pos = align4(end)


def replace_app(base, app):
    pos, start, end, trailer = locate(base)
    check(base[start:end] != app, "Input is the V1 binary, not replacement")
    # Only the file-size field, its data and alignment padding change.
    result = (base[:pos+54] + f"{len(app):08X}".encode() + base[pos+62:start]
              + app + bytes((-len(app)) % 4) + base[align4(end):trailer])
    result += bytes((-len(result)) % 512)
    _, s, e, _ = locate(result)
    check(result[s:e] == app, "Replacement mismatch")
    return result


def add_nor_header(raw, compressed):
    # Same 12-byte outer wrapper as V3. The JZLZMA header stays in the payload.
    check(compressed[:8] == struct.pack("<II", 0x8000, len(raw)),
          "Bad JZLZMA dictionary/size: wrong output or already wrapped")
    wrapped = struct.pack("<III", len(raw), len(compressed), 0x27051956) + compressed
    check(len(wrapped) <= 0x900000, "Rootfs exceeds the 9 MiB NOR partition")
    return wrapped


def add_text(raw, path, content):
    idx = {}
    _, _, _, end = locate(raw, idx)
    check(b"app" in idx and stat.S_ISDIR(idx[b"app"][3][1]), "Missing /app directory")
    key = b"app/" + path.name.encode()
    check(key not in idx, f"/app/{path.name} already exists; refusing duplicate")
    used = {v[3][0] for v in idx.values()}
    ino = 1
    while ino in used:
        ino += 1
    name = key + bytes(1)
    fields = [ino, 0o100644, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name), 0]
    entry = b"070701" + b"".join(f"{i:08X}".encode() for i in fields) + name
    entry += bytes(-len(entry) % 4) + content + bytes(-len(content) % 4)
    pos = idx[b"TRAILER!!!"][0]
    out = raw[:pos] + entry + raw[pos:end]
    out += bytes(-len(out) % 512)
    after = {}
    locate(out, after)
    _, first, last, fields = after[key]
    check(out[first:last] == content and fields[1] == 0o100644, "TXT entry verification failed")
    return out


def build(app_path, dest, txt):
    import re
    if txt is not None:
        check(txt.is_file() and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]*", txt.name, re.I)
              and len(txt.name) <= 255, "Supply an existing file with a simple filename")
        content = txt.read_bytes()
        check(len(content) < 0x900000, "Added file unexpectedly large")
    check(not dest.is_symlink() and (not dest.exists() or
          (dest.is_dir() and not any(dest.iterdir()))),
          f"Refusing to overwrite {dest}. Use a fresh version number.")
    base = BASE.read_bytes()
    check(sha(base) == V1_SHA, "V1 CPIO SHA-256 mismatch")
    _, start, end, _ = locate(base)
    app = app_path.read_bytes() if app_path else base[start:end]
    check(len(app) >= 52 and app[:6] == b"\x7fELF\x01\x01"
          and int.from_bytes(app[16:18], "little") in (2, 3)
          and app[18:20] == b"\x08\0", "Input is not a 32-bit little-endian MIPS ELF program")
    check(sha(app) != OLD_APP_SHA, "This is the previous V2/V3 app. Select your new replacement file.")
    check(hashlib.md5(app).hexdigest() != "d0845e5a80ae9151de716fe1c49a068b", "Input is the V4 binary")
    check(sha(TOOL.read_bytes()) == TOOL_SHA, "Unexpected Ingenic compressor SHA-256")
    check(DECODER.is_file(), f"Missing {DECODER}")
    others = {}
    for name, size in OTHER.items():
        source = WIN / "wt_image" / name
        check(source.stat().st_size == size, f"{source} differs in size from the V1 OTA set")
        others[name] = source.read_bytes()
    print("V1 verified. T32 source:", app_path or "unchanged V1")
    print("T32 SHA256:", sha(app), flush=True)
    raw = replace_app(base, app) if app_path else base
    if txt is not None:
        raw = add_text(raw, txt, content)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".prj007-") as tmp:
        work = Path(tmp)
        (work / "t32_ext_bin").write_bytes(app)
        (work / "BUILD.txt").write_text(f"Build: {dest.name}\nSource: {app_path}\nBase: {V1_SHA}\nApp: {sha(app)}\n" + "".join(f"{k}: {sha(v)}\n" for k,v in others.items()))
        (work / "rootfs_base.cpio").write_bytes(base)
        if txt is not None:
            with (work / "BUILD.txt").open("a") as log:
                print(f"/app/{txt.name}: {sha(content)}", file=log)
        cp = work / "rootfs_camera.cpio"
        cp.write_bytes(raw)
        subprocess.run([str(TOOL), "-z", "-k", "-f", "-1", cp.name], cwd=work, check=True)
        check(cp.read_bytes() == raw, "Compressor modified the input archive")
        wrapped = add_nor_header(raw, (work / "jz_lzma_out.bin").read_bytes())
        (work / ROOT).write_bytes(wrapped)
        stage = work / "wt_image"
        stage.mkdir()
        files = dict(others)
        files[ROOT] = wrapped
        for name, data in files.items():
            (stage / name).write_bytes(data)
        # Deliberately plain tar, not gzip, following the previous PRJ007 build.
        subprocess.run(["tar", "-cvf", OTA, "./wt_image/"], cwd=work, check=True)
        archive = work / OTA
        with tarfile.open(archive, mode="r:") as tar:
            entries = tar.getmembers()
            check(len(entries) == len(files)+1 and sum(m.isdir() for m in entries)==1,
                  "Unexpected entries in OTA")
            for name, data in files.items():
                m = tar.getmember("./wt_image/" + name)
                check(m.isfile() and tar.extractfile(m).read() == data, f"OTA mismatch: {name}")
            packed = tar.extractfile("./wt_image/" + ROOT).read()
        check(struct.unpack_from("<III", packed) == (len(raw), len(packed)-12, 0x27051956),
              "Invalid packaged NOR header")
        (work / "payload_check.bin").write_bytes(packed[12:])
        verified = work / "rootfs_verified.cpio"
        subprocess.run([sys.executable, str(DECODER), "payload_check.bin", verified.name],
                       cwd=work, check=True)
        check(verified.read_bytes() == raw, "Packaged rootfs failed round-trip comparison")
        extracted = subprocess.run(["cpio", "-i", "--to-stdout", "app/t32_ext_bin"],
                                   input=raw, stdout=subprocess.PIPE, cwd=work, check=True).stdout
        check(extracted == app, "cpio did not return the exact replacement binary")
        if app_path: check(app == app_path.read_bytes(), "Input app changed while building")
        if txt is not None:
            got = subprocess.run(["cpio", "-i", "--to-stdout", "app/"+txt.name],
                                 input=verified.read_bytes(), stdout=subprocess.PIPE, cwd=work, check=True).stdout
            check(got == content == txt.read_bytes(), "Packaged TXT mismatch")
            print(f"PASS: /app/{txt.name} verified, SHA256: {sha(content)}")
        sums = "".join(f"{sha((work/name).read_bytes())}  {name}\n"
                       for name in (cp.name, ROOT, OTA))
        (work / "SHA256SUMS").write_text(sums)
        (work / "T32.sha256").write_text(f"{sha(app)}  app/t32_ext_bin\n")
        # Publish only a verified local directory. Leave source and prior OTAs alone.
        if dest.exists():
            check(not any(dest.iterdir()), "Output folder changed during build")
        work.rename(dest)
    print("PASS: /app/t32_ext_bin matches the supplied file byte for byte.")
    print("PASS: NOR header, rootfs round trip and all five OTA members verified.")
    print(f"Rootfs (with header): {len(wrapped)} / {0x900000} bytes")
    print(sums, end="")
    print("OTA:", dest / OTA)
    print("Local build only. No upload, hardware boot test or flash was performed.")



def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("version",type=int,help="New release number (5 or higher)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--binary",type=Path,help="Override t32_ext_bin_vN")
    mode.add_argument("--keep-app",action="store_true",help="Keep V1 T32 unchanged")
    p.add_argument("--add","--txt",dest="extra",type=Path,help="Add one new regular file to /app")
    args=p.parse_args()
    if args.version < 5: p.error("Use version 5 or later")
    if args.keep_app and not args.extra: p.error("--keep-app requires --add")
    def local(path):
        return WIN / path.expanduser()
    src = None if args.keep_app else local(args.binary or Path(f"t32_ext_bin_v{args.version}"))
    try:
        build(src, EXP / f"firmware_v{args.version}", local(args.extra) if args.extra else None)
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError, KeyError) as e:
        sys.exit(f"STOP: {e}")

if __name__ == "__main__":
    main()
