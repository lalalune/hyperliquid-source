"""RE-009 #3910. Run from repository root after make fde-index."""
import hashlib
from collections import deque
import re
import subprocess
from pathlib import Path

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
print("RE-009 #3910 node #115", digest)
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("target")
for tool in ("objdump", "readelf"):
    print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
for line in subprocess.check_output(["readelf", "-rW", node], text=True).splitlines():
    if re.match("000000000(64e(11e0|0fb0|10a0|11d8)|64df(490|9f0)) ", line):
        print(line)

# Select instruction starts only after disassembling from each FDE start.
sites = {
    "0x1546700": "15467c1 15467d1",
    "0x1560ab0": "1560abe 1560b5a 1560b5f 1560b70 1560b72 1560b80 1560bbf 1560c2d 1560c32 1560c43 1560c45 1560c6d 1560d31",
    "0x1560e30": "1560e44 1560ec7 1560ecc 1560ece 1560f36 1560f96",
    "0x1570bf0": "1570bf5 1570bf9 1570c33 1570c60",
    "0x16961b0": "1696356 169635d 1696365 1696370 169639f 16963a8 1696410 1696418 169641d 1696422 169642b 1696431 1696436 16966ed 16966f8 16966fd 169670d 169671b",
    "0x1696730": "1696737 1696763 1696771",
    "0x1696780": "1696789 16967ab 16967af 16967b2 1696811 169681c 169682e 1696834 1696838 169683b 169684b 1696859",
}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines():
    start, end, *_ = row.split()
    if start not in sites:
        continue
    print(row)
    wanted = set(sites.pop(start).split())
    out = subprocess.check_output(["objdump", "-dw", "-Mintel", "--start-address="+start,
                                   "--stop-address="+end, node], text=True)
    for line in out.splitlines():
        pc = line.partition(":")[0].strip()
        if pc in wanted:
            print(line.partition(" <")[0])
            wanted.remove(pc)
    if wanted:
        raise ValueError(wanted)
if sites:
    raise ValueError(sites)

# Exact #115 LSDA headers and ULEB call-site bytes, including action indices.
def check(image):
    for va, expected in (
        (0x18cf94, "ff9b1d0118a001a602da0a00b30a10c50a00c80a0ad40a01d20a270000"),
        (0x18cfb8, "ffff0108070630000d420000"),
        (0x18cfc4, "ff9b1901152f09c8010072259c0100b80108c20101c001270000"),
        (0x1560f96, "c6432800"), (0x1560c6d, "c6432801"), (0x1560d31, "c6432800"),
        (0x1696436, "48894850"), (0x1570bf9, "0f104f18"),
    ):
        offset = va if va < 0x1419300 else va - 0x1000
        if image[offset:offset + len(expected)//2].hex() != expected:
            raise ValueError(hex(va))


def uleb(stream):
    value = shift = 0
    while stream:
        byte = stream.popleft()
        value |= (byte & 127) << shift
        if byte < 128:
            return value
        shift += 7
    raise ValueError("truncated ULEB")


check(data)
for base, va, header in ((0x16961b0, 0x18cf94, 5), (0x1696730, 0x18cfb8, 4),
                         (0x1696780, 0x18cfc4, 5)):
    start = va + header
    end = start + data[start - 1]
    print(hex(va), data[va:end].hex())
    stream = deque(data[start:end])
    while stream:
        lo, size, pad, action = (uleb(stream) for _ in range(4))
        print(f"  [{base+lo:#x},{base+lo+size:#x}) pad={base+pad if pad else 0:#x} action={action}")

copy = bytearray(data)
for offset in (0x18cfd0, 0x1560f99-4096, 0x1560c70-4096, 0x1696439-4096, 0x1570bfc-4096):
    copy[offset] ^= 1
    try:
        check(copy)
    except ValueError as error:
        print("rejected file offset", hex(offset), "at VA", error)
    else:
        raise RuntimeError("mutation accepted")
    copy[offset] ^= 1
