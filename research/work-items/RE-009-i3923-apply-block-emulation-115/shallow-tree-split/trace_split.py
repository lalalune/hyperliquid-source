"""Static #115 ELF inspection only. Run from the repository root."""
import hashlib
import pathlib
import re
import subprocess
import sys

import capstone

if not __debug__:
    sys.exit("requires assertions")
target = pathlib.Path("artifacts/node/115/hl-node")
image = target.read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #3923 Linux x86-64 node #115", digest)
print(sys.version.split()[0], "capstone", capstone.__version__)
print(subprocess.check_output(["readelf", "-v"], text=True).splitlines()[0])
sections = subprocess.check_output(["readelf", "-WS", target], text=True)
text = next(line.split() for line in sections.splitlines() if " .text " in line)
base, offset, size = (int(x, 16) for x in text[3:6])
print(".text", hex(base), hex(offset), hex(size))
frames = subprocess.check_output(["readelf", "-wf", target], text=True)
bounds = {int(a, 16): int(b, 16) for a, b in re.findall(
    r" FDE .*? pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames)}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoded = {}
for start in (0x5a04e40, 0x4de4a60, 0x4de5ad0, 0x4ca3ca0, 0x51e06d0):
    end = bounds[start]
    assert base <= start < end <= base + size
    body = image[start-base+offset:end-base+offset]
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    decoded.update((i.address, i) for i in instructions)
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())

for site, dest in [(0x5a0584e,0x4de4a60),(0x5a05ee3,0x4de5ad0),
                   (0x4de4ab7,0x4ca3ca0),(0x4de5b22,0x4ca3ca0),
                   (0x5a05e76,0x51e06d0),(0x5a05f96,0x51e06d0)]:
    i = decoded[site]
    assert (i.mnemonic,i.op_str) == ("call",hex(dest))
for site, limit in [(0x4de4bbf,31),(0x4de4d92,31),(0x4de5c52,31),(0x4de5da7,31),
                    (0x4ca3fef,12),(0x4ca412a,12)]:
    i = decoded[site]
    assert i.mnemonic == "cmp" and i.op_str.endswith(", "+hex(limit))
    assert decoded[site+i.size].mnemonic == ("ja" if limit == 31 else "jae")
for lo, hi in [(0x5a05833,0x5a058ba),(0x5a05e41,0x5a05fc1),
               (0x4de4a91,0x4de4b12),(0x4de5b00,0x4de5b70),
               (0x4de4bbf,0x4de4bc9),(0x4de4d92,0x4de4d9c),
               (0x4de5c52,0x4de5c5c),(0x4de5da7,0x4de5db1),
               (0x4ca3ca0,0x4ca3d69),(0x4ca3f23,0x4ca419a),
               (0x4ca4483,0x4ca4510),(0x51e06d0,0x51e0710),
               (0x51e08f0,0x51e099c)]:
    print()
    for addr, i in decoded.items():
        if lo <= addr < hi:
            print(f"{addr:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}".rstrip())
