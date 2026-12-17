"""Decode a core::panic::Location in node #115: RELATIVE file pointer, length, line, column."""
import struct
import subprocess
import sys

BIN = "artifacts/node/115/hl-node"
data = open(BIN, "rb").read()
secs = subprocess.run(["readelf", "-SW", BIN], capture_output=True, text=True, check=True).stdout.splitlines()


def va2off(va):
    for line in secs:
        p = line.replace("[ ", "[").split()
        if len(p) > 6 and p[0].startswith("[") and p[2] != "NOBITS":
            try:
                a, o, z = int(p[3], 16), int(p[4], 16), int(p[5], 16)
            except ValueError:
                continue
            if a and a <= va < a + z:
                return va - a + o
    raise SystemExit(f"{va:#x} not in a loaded section")


rel = subprocess.run(["readelf", "-rW", BIN], capture_output=True, text=True, check=True).stdout
for arg in sys.argv[1:]:
    want = int(arg, 16)
    ptr = None
    for line in rel.splitlines():
        p = line.split()
        if p and p[0].lstrip("0") == hex(want)[2:] and "RELATIVE" in line:
            ptr = int(p[-1], 16)
    o = va2off(want)
    plen, ln, col = struct.unpack("<QII", data[o + 8:o + 24])
    path = data[va2off(ptr):va2off(ptr) + plen].decode()
    print(f"Location {want:#x}: file ptr {ptr:#x} len {plen} -> {path}:{ln}:{col}")
