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
for start in (0x5a04e40, 0x4de4a60, 0x4de5ad0, 0x5b9b710, 0x5b74f20, 0x57f2d30):
    end = bounds[start]
    assert base <= start < end <= base + size
    body = image[start-base+offset:end-base+offset]
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    decoded.update((i.address, i) for i in instructions)
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())

for site, callee in [(0x5a0584e, 0x4de4a60), (0x5a05ee3, 0x4de5ad0),
                     (0x4de4cd7, 0x5b9b710), (0x4de5ce1, 0x5b74f20),
                     (0x4de5b8d, 0x57f2d30)]:
    call = decoded[site]
    assert call.mnemonic == "call" and call.op_str == hex(callee)
for addr in (0x4de4bbf, 0x4de4d92, 0x4de5c52, 0x4de5da7):
    ins = decoded[addr]
    assert ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x1f")
    assert decoded[addr + ins.size].mnemonic == "ja"
for addr in (0x5a05853, 0x5a05ee8):
    assert decoded[addr].op_str == "rax, qword ptr [rbx]"
for addr in (0x5a05b11, 0x5a05f5b):
    ins = decoded[addr]
    assert ins.mnemonic == "call" and addr + ins.size + int.from_bytes(
        ins.bytes[-4:], "little", signed=True) == 0x64df4a0

for lo, hi in [(0x5a05833, 0x5a05869), (0x5a05af6, 0x5a05b1c),
               (0x5a05ec8, 0x5a05efa), (0x5a05f44, 0x5a05f63),
               (0x4de4a71, 0x4de4b12), (0x4de4b41, 0x4de4b9a),
               (0x4de4bbf, 0x4de4c00), (0x4de4cd2, 0x4de4cef),
               (0x4de4d76, 0x4de4d9c), (0x4de4ea6, 0x4de4ec2),
               (0x4de4fc8, 0x4de5013), (0x4de5ae1, 0x4de5bae),
               (0x4de5c52, 0x4de5c74), (0x4de5cd4, 0x4de5cf9),
               (0x4de5d86, 0x4de5db1), (0x4de5f58, 0x4de5f9b),
               (0x5b9b720, 0x5b9b78a), (0x5b74f30, 0x5b74f9a),
               (0x57f2d30, 0x57f2e12)]:
    print()
    while lo < hi:
        ins = decoded[lo]
        print(f"{lo:x} {ins.bytes.hex():22s} {ins.mnemonic} {ins.op_str}".rstrip())
        lo += ins.size
