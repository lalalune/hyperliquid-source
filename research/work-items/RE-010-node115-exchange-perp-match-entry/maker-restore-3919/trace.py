"""RE-010 #3919. Extract selected static ELF witnesses from node 115."""
import hashlib
import platform
import bisect
import subprocess
from pathlib import Path

import capstone

elf = Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-010 #3919 Linux x86-64 #115", digest)
print("python3", platform.python_version(), "capstone", capstone.__version__)
print("python3 -B", Path(__file__).resolve().relative_to(Path.cwd()))
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    if line.startswith(("00000000064e9628 ", "00000000064df508 ")):
        print(line)

# Each site must decode from the start of the enclosing unwind range.
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
sites = set()
for route in (
    "422ef08 3c13796 3c2f576 462fddf 420145c 461591f 38cda2f 42188e6 464e9ff 4219482 449a7a9 44f451a 449b4c2 46647c3",
    "3c13536 422e62e 3ef18fa 404c4d6 40909db 3efd90b 3fc73d2 38b0fd1 4043157 3f81df2 389bab9 4117eaa 4003579 3fc1808 38a5ff3 4219fcf 40261d9 3fe31ee 451adad",
):
    sites.update(int(s, 16) for s in route.split())
# Inclusive ranges of instruction starts. No operand normalization.
windows = """
3c128a2 422e6aa 422ee82 3c13744 3c2f520-3c2f53e 420140a-4201419
38cd9d9-38cd9f7 42188d4-42188e6 464e8ed 464e9f4-464ea0d
4219321-4219324 4219363 4219428-4219437 4219462-4219482
449a529 449a7a2-449a7a9 44f44ce-44f44e0 44f4514-44f451a
449b225 449b2e9-449b2f1 449b49c-449b4eb 4664755-466475b
466478e-4664793 46647ac 46647bd-46647c3
36ae2dc-36ae2df 36ae318-36ae336 36ae37f-36ae38c 36ae39b-36ae3ae 36ae3c7-36ae3e8
3fc17c5 38a5f94-38a5fa3 38a5fb0-38a5fc4 38a5ff3-38a6047
4219fae-4219fdc 421a01d-421a02a 421a056-421a068
4025974 4025a6c 40261d3-4026215 402648f-40264a8 4026d34 4026cf8-4026d0d 4026ddc
4026a33-4026a48 4026ad4-4026afe 4026b73-4026b91 4026bb6 4026bf3-4026c12
3fe29c4 3fe2a71 3fe2ab3 3fe2ac8 3fe2b69-3fe2b91
4451813-4451857 445191d-4451930 4451959-4451961
3fe2e8a-3fe2e99 3fe2ecf 3fe31c1-3fe324b 3fe41aa-3fe41f4
451ad0f-451ad1f 451ad43 451ad63 451ad83-451adad 451adb2-451adf4
411d83a 411d843 411d8ce 411e128-411e170 411e227-411e25e 411e3e2-411e419 411e08c-411e0ce
3fe353d-3fe356f 3fe36c5-3fe36fd 3fe35d2-3fe360f 3fe3635 3fe36c0 3fe3bd3-3fe3bff
"""
ranges = []
for item in windows.split():
    pair = item.split("-")
    ranges.append((int(pair[0], 16), int(pair[-1], 16)))
wanted = sites | {a for a, _ in ranges}
ordered = sorted(wanted)
inst = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, b = (int(x, 16) for x in line.split()[:2])
    if bisect.bisect_left(ordered, a) == bisect.bisect_left(ordered, b):
        continue
    print(f"FDE {a:x}..{b:x}")
    for i in md.disasm(data[a-4096:b-4096], a):
        v = i.address
        if v in sites or any(lo <= v <= hi for lo, hi in ranges):
            inst[v] = i
            print(f"{v:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
if wanted - inst.keys():
    raise ValueError([hex(x) for x in wanted - inst.keys()])
for v in sites:
    if inst[v].bytes[0] != 0xe8:
        raise ValueError(hex(v))
print("direct calls", len(sites))
for a, n in [(0x458fc8,8), (0x7ba2ff,9), (0x7c89c2,5), (0x7a0370,3),
             (0x7c8770,1), (0x7c82ba,1), (0x7d0c8d,1), (0x7d0bd7,1),
             (0x7d082f,1), (0x79c5d6,1), (0x79ccaf,1), (0x79cc47,1),
             (0x7d28fa,9), (0x454e40,16), (0x7c1b64,2), (0x4325c4,19), (0x43351a,21)]:
    print(hex(a), data[a:a+n])


def jump(base, index):
    raw = data[base+4*index:base+4*index+4]
    dest = base + int.from_bytes(raw, "little", signed=True)
    print(f"{base:x}[{index}] {raw.hex()} -> {dest:x}")
    return dest


for key, dest in [(b"b", 0x445184f), (b"i", 0x445184f), (b"B", 0x4451959),
                  (b"builder", 0x445191d)]:
    print("key", key)
    addr = jump(0x7cda20, len(key)-1)
    if addr == 0x4451830 and 0 <= key[0]-0x52 <= 0x22:
        addr = jump(0x7cda54, key[0]-0x52)
    elif addr == 0x4451830:
        addr = 0x4451959
    if addr != dest:
        raise ValueError(key)
if jump(0x7bfd3c, 6) != 0x3fe2e8a:
    raise ValueError("builder arm")

# Compare independently decoded displacements and sentinels. Mutate only
# extracted values in memory, keeping the target and the raw log intact.
write = inst[0x449a7a2].bytes[-1] + inst[0x449b49c].bytes[-1]
read = inst[0x4026bf3].bytes[-1]
unseen = int.from_bytes(inst[0x3fe2a71].bytes[2:], "little")
null = int.from_bytes(inst[0x451ad1f].bytes[2:], "little")
delta = int.from_bytes(inst[0x3fe3555].bytes[-1:], "little", signed=True)
for offset, marker, expected in [(write, unseen+delta, True),
                                 (write+8, unseen+delta, False),
                                 (write, (unseen+delta)^1, False)]:
    same = (offset, marker) == (read, null)
    print(f"writer={offset:#x} missing={marker:#x} reader={read:#x} null={null:#x} equal={same}")
    if same != expected:
        raise ValueError("order field control")
