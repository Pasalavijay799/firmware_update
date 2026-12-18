#!/usr/bin/env python3

from pathlib import Path
import hashlib
import subprocess
import shutil
import struct
import sys
import tarfile

if len(sys.argv) != 2 or not sys.argv[1].isdigit():
    sys.exit("Usage: python3 build_prj007_portable.py 8")

version = int(sys.argv[1])

if version < 5:
    sys.exit("Use version 5 or higher")

# ---- YOUR PATHS: replace the text inside quotes, or leave it to be prompted. ----
# Use Linux/WSL paths. Relative paths start in the directory you run from.
V1_ROOTFS = "<Your path to the V1 rootfs_camera.cpio file>"
T32_BINARY = "<Your path to the replacement T32 binary>"
COMPRESSOR = "<Your path to the Ingenic toolchain lzma executable>"
DECODER = "<Your path to jzlzma_decompress.py>"
OTA_INPUT = "<Your path to the wt_image folder>"
OUTPUT = "<Your path to the parent folder for builds>"
# Optional in T32_BINARY: use t32_ext_bin_v{version} for numbered inputs.
# ---- End of settings ----

def user_path(value, folder=False, output=False):
    if value.startswith("<"):
        try:
            value = input(value[1:-1] + ": ").strip()
        except EOFError:
            sys.exit("Missing path. Fill in the settings at the top of this file.")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    if not value.strip():
        sys.exit("ERROR: Empty path")
    path = Path(value.replace("{version}", str(version))).expanduser().resolve()
    if output and not path.exists():
        return path
    if not (path.is_dir() if folder else path.is_file()):
        sys.exit(f"ERROR: Expected a {'folder' if folder else 'file'}: {path}")
    return path

original = user_path(V1_ROOTFS)
new_app = user_path(T32_BINARY)
tools = user_path(COMPRESSOR)
decoder = user_path(DECODER)
ota_input = user_path(OTA_INPUT, folder=True)
work = user_path(OUTPUT, folder=True, output=True) / f"firmware_v{version}"

ota_name = "wt_image.tar_20260429191704.gz"

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def check(condition, message):
    if not condition:
        sys.exit("ERROR: " + message)

def align4(n):
    return (n + 3) & ~3

print(f"\n===== BUILDING FIRMWARE V{version} =====\n")

check(original.is_file(), "V1 rootfs missing")
check(new_app.is_file(), f"Missing {new_app}")
check(tools.is_file(), "Compressor missing")
check(decoder.is_file(), "Decompressor missing")

if work.exists() and any(work.iterdir()):
    sys.exit(f"ERROR: Existing build folder is not empty: {work}")

work.mkdir(parents=True, exist_ok=True)

print("[1] Copying working V1 rootfs")

shutil.copyfile(original, work / "rootfs_base.cpio")
shutil.copyfile(new_app, work / "t32_ext_bin")

data = original.read_bytes()
new = new_app.read_bytes()

check(
    sha256(data) ==
    "fa95d289947936f19694b7f2d62a1d14c51d7943d185e674a513881341dae74e",
    "V1 rootfs checksum mismatch"
)

check(new[:6] == b"\x7fELF\x01\x01", "Invalid ELF binary")
check(new[18:20] == b"\x08\x00", "Not a MIPS binary")

print("PASS: V1 rootfs verified")
print("New T32 MD5:", hashlib.md5(new).hexdigest())

print("\n[2] Replacing only /app/t32_ext_bin")

pos = 0
matches = []

while True:
    h = data[pos:pos+110]

    check(len(h) == 110 and h[:6] == b"070701",
          "Invalid CPIO archive")

    size = int(h[54:62], 16)
    namesize = int(h[94:102], 16)

    name = data[pos+110:pos+110+namesize-1]

    start = align4(pos+110+namesize)
    end = align4(start+size)

    check(end <= len(data), "Truncated archive")

    if name in (b"app/t32_ext_bin", b"./app/t32_ext_bin"):
        matches.append((pos, start, end, size))

    if name == b"TRAILER!!!":
        trailer_end = end
        break

    pos = end

check(len(matches) == 1, "T32 entry missing or duplicated")
check(not any(data[trailer_end:]), "Unexpected trailing data")

pos, start, end, oldsize = matches[0]

check(data[start:start+oldsize] != new,
      "New binary is identical to V1")

result = (
    data[:pos+54]
    + f"{len(new):08X}".encode()
    + data[pos+62:start]
    + new
    + bytes((-len(new)) % 4)
    + data[end:trailer_end]
)

result += bytes((-len(result)) % 512)

rootfs = work / "rootfs_camera.cpio"
rootfs.write_bytes(result)

print("Old binary size:", oldsize)
print("New binary size:", len(new))
print("Rootfs size:", len(result))

print("\n[3] Verifying T32 replacement")

extracted = subprocess.run(
    ["cpio", "-i", "--to-stdout", "app/t32_ext_bin"],
    input=result,
    stdout=subprocess.PIPE,
    check=True
).stdout

check(extracted == new, "T32 replacement failed")

(work / "t32_check.bin").write_bytes(extracted)

print("PASS: T32 replacement verified")

print("\n[4] Ingenic JZLZMA compression")

subprocess.run(
    [str(tools), "-z", "-k", "-f", "-1",
     "rootfs_camera.cpio"],
    cwd=work,
    check=True
)

compressed = (work / "jz_lzma_out.bin").read_bytes()

dictionary, raw_size = struct.unpack_from("<II", compressed)

check(dictionary == 0x8000, "Dictionary mismatch")
check(raw_size == len(result), "Raw size mismatch")

print("Compressed size:", len(compressed))

print("\n[5] Adding 12-byte NOR header")

header = struct.pack(
    "<III",
    len(result),
    len(compressed),
    0x27051956
)

final = header + compressed

check(len(final) <= 0x900000,
      "Rootfs exceeds 9 MiB NOR partition")

final_file = work / "rootfs_camera.cpio.jzlzma"
final_file.write_bytes(final)

print("Raw size:", len(result))
print("Compressed size:", len(compressed))
print("Header size:", len(header))
print("Final size:", len(final))
print("Remaining space:", 0x900000-len(final))
print("Magic: 0x27051956")
print("SHA256:", sha256(final))

print("\n[6] Verifying compression")

payload = work / "payload_check.bin"
verified = work / f"rootfs_verified_v{version}.cpio"

payload.write_bytes(final_file.read_bytes()[12:])

subprocess.run(
    [sys.executable, str(decoder),
     str(payload), str(verified)],
    check=True
)

check(verified.read_bytes() == result,
      "Compression verification failed")

print("PASS: Compression verified")

print("\n[7] Preparing OTA folder")

stage = work / "wt_image"
stage.mkdir()

files = {
    "boot.bin": 248012,
    "tag.bin": 454656,
    "uImage.jzlzma": 2775621,
    "FERMION_IOE_QCLI_DEMO.bin": 1241488
}

for name, expected_size in files.items():
    src = ota_input / name

    check(src.is_file(), f"Missing {name}")
    check(src.stat().st_size == expected_size,
          f"Unexpected size: {name}")

    shutil.copyfile(src, stage / name)

    check((stage / name).read_bytes() == src.read_bytes(),
          f"Copy failed: {name}")

    print("Copied unchanged:", name)

shutil.copyfile(final_file, stage / final_file.name)

print("\n[8] Creating final OTA archive")

subprocess.run(
    ["tar", "-cvf", ota_name, "./wt_image/"],
    cwd=work,
    check=True
)

ota = work / ota_name

print("\n[9] Verifying final OTA")

with tarfile.open(ota, "r:") as tar:
    for file in stage.iterdir():
        packed = tar.extractfile(
            "./wt_image/" + file.name
        ).read()

        check(packed == file.read_bytes(),
              f"OTA mismatch: {file.name}")

print("PASS: All OTA components verified")

checksums = ""

for file in [rootfs, final_file, ota]:
    checksums += f"{sha256(file.read_bytes())}  {file.name}\n"

(work / "SHA256SUMS").write_text(checksums)

(work / "BUILD.txt").write_text(
    f"Firmware: V{version}\n"
    f"Base: Firmware V1\n"
    f"Application: {new_app.name}\n"
    f"Application MD5: {hashlib.md5(new).hexdigest()}\n"
    f"Rootfs SHA256: {sha256(final)}\n"
    f"OTA SHA256: {sha256(ota.read_bytes())}\n"
)

print("\n========================================")
print(f"SUCCESS: FIRMWARE V{version} BUILT")
print("========================================")
print("Application MD5:", hashlib.md5(new).hexdigest())
print("Rootfs SHA256:", sha256(final))
print("OTA SHA256:", sha256(ota.read_bytes()))
print("Output:", ota)
print("No flashing performed.")

