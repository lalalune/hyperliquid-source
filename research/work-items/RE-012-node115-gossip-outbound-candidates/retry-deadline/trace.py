"""RE-012 #3927. Read selected linked instructions, dispatch words and timer data."""
import hashlib
from pathlib import Path
import struct
import subprocess

elf = Path("artifacts/node/115/hl-node")
image = elf.read_bytes()
digest = hashlib.sha256(image).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise SystemExit("wrong #115 image")
print(digest, elf)


def dump(*args):
    return subprocess.check_output(["objdump", *args], text=True).splitlines()


print(dump("--version")[0])
for line in dump("-h", elf):
    if line.split()[1:2] in ([".text"], [".rodata"]):
        print(line.rstrip())
for line in dump("-R", elf):
    if line.startswith(("00000000064e1248 ", "00000000064e13a0 ", "00000000064e0858 ")):
        print(line)

# .rodata has VA == file offset. Dispatch entries are signed table-relative i32.
for base, tag in [(0x939ab4, 3), (0x939b60, 3), (0x939b70, 4), (0x939b98, 3),
                  (0x939b70, 5), (0x939b88, 3), (0x938f64, 0), (0x938f64, 3)]:
    pos = base + tag * 4
    word = image[pos:pos+4]
    print(f"{base:x}[{tag}] {word.hex()} -> {base + int.from_bytes(word, 'little', signed=True):x}")
for pos in (0x4536e0, 0x4536e8, 0x4593d0):
    print(f"{pos:x} {image[pos:pos+8].hex()} {struct.unpack_from('<d', image, pos)[0]}")

# Decode from each unwind start, retaining selected sites and their original bytes.
sites = {
    "5a82670": """5a826b5 5a826bc 5a8276d 5a8277b 5a82842 5a82850 5a828e8
        5a828f6 5a8291a 5a82928 5a859be 5a859c5 5a85a16 5a85a1a 5a85a2c
        5a85a3a 5a85a3e 5a85b05 5a85b32 5a86620 5a8671f 5a869c3 5a869c8
        5a869dd 5a869e4 5a869eb 5a869f2 5a869f9 5a86a00 5a86a08 5a86a10 5a86a17
        5a86a1e 5a86a25 5a86a2a 5a86a2c 5a86a73 5a86a77 5a86a81 5a86a84 5a86a88
        5a86a8c 5a86a97 5a86a9e 5a86aa3 5a888ba""",
    "5a2f760": """5a2f773 5a2f777 5a2f787 5a2f8eb 5a2f8f0 5a2f8f6 5a2f958
        5a2f976 5a2f97a 5a2f980 5a2f986 5a2f989 5a2f98b 5a2f9bf 5a2f9c9""",
    "5cf2150": """5cf2161 5cf2164 5cf216a 5cf216f 5cf2174 5cf2177 5cf2185
        5cf2187 5cf2189 5cf218c 5cf2192 5cf2261 5cf2265 5cf226f""",
    "5c842e0": "5c842e9 5c842ed 5c842f8 5c84305",
    "5cf2d30": """5cf2da9 5cf2db9 5cf2dbd 5cf2dc1 5cf2dd3 5cf2dfb 5cf2e06 5cf2e3b 5cf2e3f 5cf2e46""",
    "5cead40": """5cead70 5cead76 5cead78 5cead81 5cead89 5cead8f 5ceadb8
        5ceade7 5ceadec 5ceadf3 5ceadfa 5ceadfe 5ceae33 5ceae3e""",
}
ranges = Path("work/index/node-115-fde.tsv").read_text().splitlines()
for start, addresses in sites.items():
    row, = (r for r in ranges if r.startswith(f"0x{start}\t"))
    print(row)
    stop = row.split()[1]
    lines = dump("-wd", "-Mintel", f"--start-address=0x{start}", f"--stop-address={stop}", elf)
    instructions = {line.split(":")[0].strip(): line.split(" <")[0] for line in lines if ":" in line}
    for address in addresses.split():
        print(instructions[address])

# Independently evaluate the selected registration arithmetic for origin (0,0).
# .text file offsets are VA - 0x1000. Read the immediate operands above.
def immediate(va, size=4, signed=False):
    offset = va - 0x1000
    return int.from_bytes(image[offset:offset+size], "little", signed=signed)


delay, = struct.unpack_from("<d", image, 0x5a86a08 + immediate(0x5a86a04, signed=True))
assert delay == 5.0
for sec, ns, expected in [(0, 0, 5000), (7, 999000000, 12999),
                          (7, 999000001, 13000), (13, 0, 18000)]:
    deadline = sec + int(delay)
    carry = ns >= immediate(0x5cead72)
    rounded = ns + immediate(0x5cead83 if carry else 0x5cead8b, signed=True)
    tick = (deadline + carry) * immediate(0x5ceade8)
    tick += (rounded * immediate(0x5ceadf6)) >> immediate(0x5ceadfd, 1)
    print(f"sample=({sec},{ns}) deadline=({deadline},{ns}) tick={tick}")
    assert tick == expected
