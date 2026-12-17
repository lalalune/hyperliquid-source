"""Bind the six HIP-3 summary search edges and exercise rebuilt callers."""
from pathlib import Path
import runpy
import subprocess

prior = Path(__file__).resolve().parent.parent / "resume-arguments/check.py"
state = runpy.run_path(str(prior))
once = state["once"]
obj, sections, links, init = (state[k] for k in ("obj", "sections", "links", "init"))
helper, = [k for k in sections if "13simd_contains" in k and k.startswith(".text.")]
dest = 0x156b230
raw, code = once.body(dest)
assert len(raw) == 241 and raw == sections[helper] and not links.get(helper)
print("exact unplaced", helper, raw.hex())
mutant = bytearray(sections[helper])
mutant[2] ^= 1
assert mutant != raw
print("rejected altered early return branch", mutant[:7].hex())
for i in code:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
_, caller = once.body(0x1568de0)
calls = [i for i in caller if i.mnemonic == "call" and i.op_str == hex(dest)]
assert [i.address for i in calls] == [0x156910c, 0x1569177, 0x15691be,
                                       0x15691e7, 0x156926a, 0x1569453]
refs = [r for r in links[init] if "13simd_contains" in r[2]]
for (offset, kind, ref), op in zip(refs, calls, strict=True):
    p = int(offset, 16)
    assert kind == "R_X86_64_PLT32" and ref == helper+"-0x0000000000000004"
    assert sections[init][p-1:p+4] == bytes.fromhex("e800000000")
    assert op.address+5+int.from_bytes(op.bytes[1:], "little", signed=True) == dest
    print("source call field", offset, "target", hex(op.address), op.bytes.hex())
# Compare unordered references. Code layout and call ordering differ.
symbols = {row[-1]: int(row[0], 16) for line in once.run("objdump", "-t", obj).splitlines()
           if ".rodata.cst16" in line and (row := line.split())}
for va, char in [(0x451b60, b"/"), (0x451b70, b"m")]:
    operands = [i for i in caller if i.mnemonic == "pcmpeqb" and i.address+i.size+i.disp == va]
    assert once.data[va:va+16] == char*16 and len(operands) == 6
    fields = []
    for pos, kind, ref in links[init]:
        if ref.startswith(".LCPI"):
            base, add = ref.split("-")
            off = symbols[base]
            assert kind == "R_X86_64_PC32" and int(add, 16) == 4
            if sections[".rodata.cst16"][off:off+16] == char*16:
                fields.append(pos)
    assert len(fields) == 6
    print(hex(va), char*16, fields)
    for op in operands:
        print(hex(op.address), op.bytes.hex(), op.op_str)
needle = once.data[0x4676f2:0x4676f8]
assert needle == b"/cham/"
ref, = [r for r in links[init] if r[2].endswith("-0x0000000000000003")]
assert sections[ref[2].split("-")[0]] == needle
by = {i.address: i for i in caller}
for address in (0x1568f40, 0x1568f49, 0x1568f4f, 0x1568fc5, 0x1568fd1,
                0x1568fda, 0x15692ca, 0x1569443):
    i = by[address]
    print(hex(address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
assert 0x1568fcc+by[0x1568fc5].disp == 0x4676f3
print(ref, needle[1:])
# Expected outputs by construction for synthetic ASCII argv. Include overlapping tail,
# in-mask decoys, later true matches and a corrupt final delimiter.
count = 0
for length in (7, 19, 20, 21, 22, 37, 38, 69, 70, 71, 133, 134, 151):
    for start in sorted({0, length-7, *(x for x in (15, 16, 31, 32, 47, 48, 63, 64)
                                       if x <= length-7)}):
        for pattern in (needle, b"/chaM/", b"/cham!", b"/xham/"):
            prefix = ("x"*start if start < 6 else "/zzzmx"+"x"*(start-6))
            arg = prefix+pattern.decode()+"Y"*(length-start-6)
            expected = arg[start+6:] if pattern == needle else arg
            out = subprocess.check_output([arg, "--ignored"], executable=state["binary"], text=True)
            assert out.strip() == f'summary "{expected}"'
            count += 1
    print("argv length", length, "cumulative", count)
