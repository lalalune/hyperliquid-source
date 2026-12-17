"""Selected #115 JSON builder share witnesses. Run at repository root."""
import hashlib
import platform
import subprocess
from pathlib import Path

import capstone

elf = Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3919 Linux x86-64 #115", digest)
print("python3", platform.python_version(), "capstone", capstone.__version__)
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    if line.startswith(("00000000064e4d08 ", "00000000064e0bd0 ")):
        print(line)

# Inclusive instruction starts, decoded from enclosing unwind starts.
windows = """
4451813-4451851 3fe2b6e-3fe2b91 3fe2e8a-3fe2e99 3fe31ee 3fe353d-3fe3555
451ad0f-451ad1f 451ad43 451ad63 451ad83-451ad91 451adad 4026bf3
36ae2df 36ae318 36ae336 36ae37f-36ae38c 36ae39b-36ae3ae 36ae3c7-36ae3e8
46431a6-46431aa 4643208 464321c-4643223 4643314-464333d
36accbc 36accde 36accf4-36acd03 36acd12 36acd5b-36acd68 36acd7b-36acd8d
46468d9-46468df 3ee759d-3ee75a0 3ee75ba 3ee75dd 2eabb62 2eabb77-2eabb95
411d750-411d75c 411d82c-411d855 411d8ce-411d8e6 411d95f-411d990 411d9b7
411da9d 411db90 411dc1e-411dc52 411dccf-411dcdf 411ddf3-411ddf6
411e08c-411e0ad 411e128-411e170 411e215-411e227 411e2b3 411e31b-411e32e 411e3e2
3fbe55e 3fbe5a1 38ac6cc-38ac6ec 38ac705-38ac727 38ac75c-38ac792
40b1e35-40b1e3d 40b1f24-40b1f39 40b201c-40b2030 40b208b-40b20a7
40b212b-40b2159 40b21c2-40b21d7 40b22ad-40b22d5 40b235d-40b2372
40b241a-40b2435 40b24e9-40b24f2 40b2559-40b2562
3ef2e8d 3ef2ea2-3ef2eb1 3ef24b2 3ef24cf 3ef2515-3ef2523
3fd1f04 3fd1f6c 3fbc28a-3fbc28f 3fbc296-3fbc29c 3fbc2cf-3fbc318
2eabcfe 2eabd32-2eabd40 2eabd50-2eabd5a 2eabd67-2eabd8a 2eabd90-2eabdb6
2eabe0e-2eabe24 2eabe63-2eabe67 2eabe94
"""
ranges = []
for pair in windows.split():
    ends = pair.split("-")
    ranges.append((int(ends[0], 16), int(ends[-1], 16)))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
seen = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, b = (int(x, 16) for x in line.split()[:2])
    if not any(a <= lo < b for lo, hi in ranges):
        continue
    print(f"FDE {a:x}..{b:x}")
    for i in md.disasm(data[a-4096:b-4096], a):
        if any(lo <= i.address <= hi for lo, hi in ranges):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            seen[i.address] = i
assert all(lo in seen and hi in seen for lo, hi in ranges)
for va in (0x36accf4, 0x36acd7b, 0x36ae318, 0x36ae39f, 0x36ae3d6,
           0x40b24e9, 0x40b24f2, 0x40b2559, 0x40b2562, 0x38ac75c, 0x451ad91):
    i = seen[va]
    addr = va + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)
    size = {0x38ac75c: 10, 0x451ad91: 16}.get(va, 1)
    print(f"{va:x} -> {addr:x}", data[addr:addr+size])
for base, idx in [(0x7cda20, 0), (0x7cda54, 16), (0x7cda54, 23), (0x7bfd3c, 6)]:
    raw = data[base+4*idx:base+4*idx+4]
    print(f"{base:x}[{idx}] {raw.hex()} -> {base+int.from_bytes(raw, 'little', signed=True):x}")
write = seen[0x464332d].bytes[-1]
read = 1 << seen[0x38ac708].bytes[-1]
for stride in (write, write + 8):
    print(f"writer stride={stride} reader stride={read} equal={stride == read}")
assert read == write == 32
