"""RE-001 #3906. Read only the authenticated ELF and its make fde-index table."""
import hashlib
import struct
import subprocess
from pathlib import Path

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 Linux x86-64 node #115", digest)


def lines(*args):
    return subprocess.check_output([*args, node], text=True).splitlines()


for line in lines("readelf", "-SW"):
    if " .rodata " in line or " .text " in line:
        print(line)

for va, name in [(0x92A7BE, b"chain"), (0x92AC5E, b"replica-cmds-style"), (0x45A0A8, b"help"), (0x46CB4D, b"version")]:
    assert data[va:va + len(name)] == name
    print(hex(va), name)

slots = {0x64E1D08, 0x64E73C0, 0x64E1DA8, 0x64E1CF0, 0x64E1C60,
         0x64E1B98, 0x64E1B90, 0x64E1C58, 0x64E1C40, 0x64E1C78, 0x64E1C48}
for line in lines("readelf", "-rW"):
    if "R_X86_64_RELATIVE " in line and int(line.split()[0], 16) in slots:
        print(line)
        slots.remove(int(line.split()[0], 16))
assert not slots

# Start disassembly at the enclosing unwind range. Retain selected rows only.
sites = """
2cd83a2 2ae1a47 2ae42dc 2ae42f5 2ae430b 165decc 165e26b
163a560 163a62e 163a638 564d9a0 564d9af 564d9d3 564daa5 564de4b
1631089 1637afb 1637b08 1637bc8 1637c35 1637cda 1637ce9 1637d51 1637d5e
1637e41 1637ea5 1637f59 1637f68 166abb7 166abbe 166abc2 166abc5
1631c6e 1631c90 163a09d 163a0a4 163a0a7 163a366 163a37a 1631c9b 163291b
16311e3 16311e9 162c8b4 162c8ca 162c8d3 162c8e0 162c956 162c961 162c965
162cdfe 162ce07 162ce1d 162ce23 162ce25 162ce29 162ce2d 162ce33 162ce45
162ce4f 162ce51 162ce55 1631210 1631218 1631224 163128d 1631290
16317e3 16317ed 16317f3 163180c 1631843 163048a 163049a 16304b3
16304bb 16304cb 16304e4 16304f8 16318c5 16318c9 16319f9 1631b16
1631b37 1631b3a 1631d7f 1631d8f 1631d97 1631e13 1631e16 1631e19 1631e31
16382d4 16382f0 163830d 1638315 163831c 1638338 1638355 1633e56 16343d1
1631177 1632fcd 163339e 16333f0 16349b6 565932f 565933e 5659362
"""
wanted = {int(s, 16) for s in sites.split()}
# .text VA minus file offset is 0x1000 here. Check both dispatch and bit.
settings = int.from_bytes(data[0x163a560 - 0x1000 + 7:0x163a560 - 0x1000 + 11], "little")
assert settings == 0x1020700
root = settings | data[0x564de4b - 0x1000 + 7]
assert root == 0x1020780
table = 0x46D124
for index, bit in [(2, 18), (3, 27), (14, 41), (16, 11), (26, 7), (33, 9), (34, 8), (37, 34)]:
    entry = table + index * 4
    case = table + struct.unpack_from("<i", data, entry)[0]
    code = data[case - 0x1000:case - 0x1000 + 7]
    # SHR AL/EAX/RAX, imm8 followed by AND AL,1 and RET.
    shift = b"\xc0" if bit < 8 else b"\xc1"
    assert code.removeprefix(b"\x48").startswith(shift + bytes([0xe8, bit, 0x24, 1, 0xc3]))
    assert bool(root & (1 << bit)) == (index in (26, 33, 34))
    print(hex(entry), data[entry:entry+4].hex(), index, hex(case), bit, (root >> bit) & 1)
    wanted.add(case)

ranges = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]
for row in ranges:
    lo, hi = (int(x, 16) for x in row.split()[:2])
    if not any(lo <= va < hi for va in wanted):
        continue
    print("FDE", hex(lo), hex(hi))
    for line in lines("objdump", "-d", "-Mintel", "--insn-width=12",
                      f"--start-address={lo}", f"--stop-address={hi}"):
        head = line.partition(":")[0].strip()
        if head and all(c in "0123456789abcdef" for c in head) and int(head, 16) in wanted:
            print(line.split(" <")[0])
            wanted.remove(int(head, 16))
    if not wanted:
        break
assert not wanted, wanted
