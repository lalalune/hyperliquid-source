"""RE-001 #3906. Select linked #115 instructions from their unwind ranges."""
import hashlib
import struct
import subprocess
from pathlib import Path

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 Linux x86-64 node #115", digest)


def rows(*args):
    return subprocess.check_output([*args, node], text=True).splitlines()


slots = {0x64E1BA8, 0x64E1CB8, 0x64E1C70, 0x64E1CF8, 0x6405B68,
         0x64AAC30, 0x64DF9F8, 0x64DF508, 0x64E1C58}
for line in rows("readelf", "-rW"):
    fields = line.split()
    if len(fields) >= 3 and fields[2].startswith("R_X86_64_"):
        slot = int(fields[0], 16)
        if slot in slots:
            print(line)
            slots.remove(slot)
assert not slots

# Setting 1 passed to the override helper, in addition to pending-chain's settings.
entry = 0x46D124 + 4
case = 0x46D124 + struct.unpack_from("<i", data, entry)[0]
assert case == 0x166AC43
print(hex(entry), data[entry:entry+4].hex(), hex(case))
sites = """
564d714 564d988 564d9a0 564d9d3 564da2c 564da43 564da48 564da50 564da86 564daa5
1638ed5 1638ee0 1638ef1 1638f3b 1638f42 1638f56 166b584 166b58b 166b599 166b5a1
163112d 16311b7 1631258 1631265 163128d 1631290 16316a0 1631720 16317bf 16317ed
1631b16 1631b37 1631b87 1631bd2 1631bde 1631bed 1631bf5 1631c6e 1631c8d 1631c90
1631c9b 1631d0e 1631d1c 163291b 1632945 1631883 1632f8d 1633e56 1633e6d
1633f43 1633f48 1633f4e 1634309 163432d 1634350 16343d1
163a0a7 163a10e 163a116 163a195 163a19b 163a1a0 163a1fa 163a21a 163a224 163a239
163a305 163a307 163a30a 163a313 163a318 163a32e 163a366 163a37a
16675eb 16675ef 16675fa 166760a 1667615 166766c 166769a 16676bd 166772c 1667736 1667739
166ac43 166ac47 166ac49 16683fa 1668415 1668418 166841b 1668883 166888f 16688a2
163b9a0 163b9a2 163b9b0 163b9b9
165019b 165019f 1651585 165159a 1651604 1651615 1651a06 1651a10 1651a16 1651a1d
1651a70 167508d
"""
wanted = {int(s, 16) for s in sites.split()}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    lo, hi = (int(x, 16) for x in row.split()[:2])
    if not any(lo <= pc < hi for pc in wanted):
        continue
    print("FDE", hex(lo), hex(hi))
    for line in rows("objdump", "-d", "-Mintel", "--insn-width=12",
                     f"--start-address={lo}", f"--stop-address={hi}"):
        pc = line.partition(":")[0].strip()
        if pc and all(c in "0123456789abcdef" for c in pc) and int(pc, 16) in wanted:
            print(line.split(" <")[0])
            wanted.remove(int(pc, 16))
    if not wanted:
        break
assert not wanted, wanted

flags = struct.unpack_from("<I", data, 0x564D9D3 - 0x1000 + 7)[0]
threshold = data[0x1651A06 - 0x1000 + 4]
mask = data[0x1651A16 - 0x1000 + 6]
assert (flags, threshold, mask) == (0x425, 2, 2)
for count, word, expected in [(1, flags, False), (2, flags, True), (2, flags ^ mask, False)]:
    duplicate = count >= threshold and not word & mask
    assert duplicate == expected
    print("count", count, "flags", hex(word), "duplicate", duplicate)
