"""Static #115 constants selection. Run from the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise SystemExit("wrong node")
print("RE-002 #3909 Linux x86-64 #115", digest)
print(subprocess.check_output(["objdump", "--version"], text=True).splitlines()[0])

# readelf -lW -SW: RX delta 0x1000, rodata delta zero, .rela.dyn entries 24 B.
rel = {slot: target for slot, kind, target in
       struct.iter_unpack("<QQq", data[0x6be8:0x6be8 + 0x163cc8]) if kind == 8}


def check(condition, label):
    if not condition:
        raise ValueError(label)


def indirect(pc, target, links):
    op, offset = struct.unpack_from("<2si", data, pc - 0x1000)
    slot = pc + 6 + offset
    check(op == b"\xff\x15" and links.get(slot) == target, hex(pc))
    return slot


for pc, dest in [
    (0x1778698, 0x17783e0), (0x177843c, 0x5ca4940),
    (0x1777341, 0x5c56b60), (0x1777124, 0x5c56b60),
    (0x1777649, 0x5c56dd0), (0x177783b, 0x5c56dd0),
    (0x1777a21, 0x1773fd0), (0x1777a3b, 0x1773fd0),
    (0x1773ff6, 0x5ca4940), (0x1774036, 0x1775500),
    (0x5ca4c25, 0x16815e0),
    (0x177408a, 0x1680c30), (0x17740b1, 0x1680c30),
]:
    slot = indirect(pc, dest, rel)
    print(f"{pc:#x} via {slot:#x} -> {dest:#x}")
    try:
        indirect(pc, dest, {slot: dest + 8})
    except ValueError:
        continue
    raise ValueError("shifted target accepted")
print("13 shifted call targets rejected")
check(rel[0x6411290] == 0x1774e40 and rel[0x6411298] == 0x1774cf0, "descriptors")
size, kind = struct.unpack_from("<QQ", data, 0x64c2dd8 - 0x2000)
message = rel[0x64c2dd0]
check(data[message:message + size] == b"stream did not contain valid UTF-8", "UTF-8")
check(data[0x481fb5:0x481fc4] == b"VariantNotFound", "formatter")
print(f"0x64c2dd0 -> {message:#x} kind={kind}", data[message:message + size])
print("0x6411298 drop -> 0x1774cf0, 0x6411278 +24 -> 0x1774e40", data[0x481fb5:0x481fc4])

# Selected instruction windows for manual branch review. Preserve bytes.
for start, stop in [
    (0x1778698, 0x177869e), (0x17786ce, 0x17786d2),
    (0x177843c, 0x177845f), (0x17784ae, 0x17784c4), (0x1778525, 0x1778534),
    (0x1775e19, 0x1775e23), (0x1777277, 0x177727c), (0x17772b0, 0x17772b9),
    (0x1777341, 0x1777373), (0x1777440, 0x177744a), (0x1777645, 0x1777651),
    (0x1777666, 0x1777678), (0x17776a0, 0x17776ad), (0x1777837, 0x177784d),
    (0x1777927, 0x1777959), (0x1777a1a, 0x1777a27), (0x1777a30, 0x1777a41),
    (0x1777a59, 0x1777a6d), (0x17730ef, 0x177310f), (0x1777136, 0x1777155),
    (0x1777184, 0x1777196), (0x17770fc, 0x1777101), (0x1777c43, 0x1777c4d),
    (0x5ca4c08, 0x5ca4c6c), (0x1774e40, 0x1774e59),
    (0x1774011, 0x1774040), (0x1774072, 0x1774090), (0x1774099, 0x17740b7),
    (0x5c56df4, 0x5c56dfb), (0x5c56e35, 0x5c56e80), (0x5c56eb7, 0x5c56ec5),
    (0x5c571e8, 0x5c57257),
]:
    output = subprocess.check_output([
        "objdump", "-d", "-w", "-Mintel", f"--start-address={start:#x}",
        f"--stop-address={stop:#x}", node], text=True)
    for line in output.splitlines():
        if "\t" in line:
            print(line.split(" <")[0].strip())

base = 0x946380
for char, offset in enumerate(struct.unpack_from("<84i", data, base), 0x22):
    dest = base + offset
    expected = 0x5c56ead
    if char in b'"/\\bfnrt':
        expected = 0x5c56e10
    elif char == ord("u"):
        expected = 0x5c56e6c
    check(dest == expected, chr(char))
    if dest != 0x5c56ead:
        print(f"escape {chr(char)!r} -> {dest:#x}")

for slot, shift in [(0x64ec4f8, 4), (0x64ec500, 0)]:
    table = struct.unpack_from("<256h", data, rel[slot])
    for byte, value in enumerate(table):
        ch = chr(byte)
        expected = int(ch, 16) << shift if ch in "0123456789abcdefABCDEF" else -1
        check(value == expected, (slot, byte, value))
    print(f"{slot:#x} -> {rel[slot]:#x} shift {shift}: all 256 entries verified")
