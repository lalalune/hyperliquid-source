# SPDX-License-Identifier: MIT
"""Run from repository root with python3 -IB."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

here = Path(__file__).resolve().parent
items = Path("research/work-items")
prior = items / "RE-001-node115-staking-link-confirm"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise SystemExit("requires assertions")

with open("artifacts/node/115/hl-node", "rb") as f:
    h = sha256()
    while chunk := f.read(1 << 20):
        h.update(chunk)
    assert h.hexdigest() == digest
    fde = 0xef378c
    f.seek(fde)
    size, back, delta, length = unpack_from("<IIiI", f.read(16))
    start = fde + 8 + delta
    assert (size, fde + 4 - back, start, length) == (76, 13266648, 0x469fe90, 1114)
    f.seek(start - 0x1000)  # .text VA 0x1419300, file 0x1418300
    body = f.read(length)

print(here.name, digest, hex(start), hex(start + length), sha256(body).hexdigest())
census = (prior / "census.json").read_bytes()
assert sha256(census).hexdigest() == "11dcd3ddf2d3f14b927ac086aa87447493562bacf6526dd3b6697392117a0658"
record = json.loads(census)["records"][0]
old = (prior / "bodies.bin").read_bytes()
assert sha256(old).hexdigest() == record["source_body_sha256"]
assert sha256(body).hexdigest() == record["target_body_sha256"]
diff = [i for i in range(length) if old[i] != body[i]]
fields = [r["offset"] for r in record["relocations"] if r["width"] == 4]
assert len(fields) == 16 and diff == [x+i for x in sorted(fields) for i in range(4)]
placed = items / "RE-008-i3928-staking-vote-and-link-relocations-final/placed.bin"
assert placed.read_bytes()[2964:] == body
print("original", sha256(old).hexdigest(), "1050/1114 raw, differing 4-byte fields", fields)
print("prior placed 1114/1114 raw (10 target-derived fields)")

cmd = ["rustup", "run", "1.95.0", "rustc", "--edition=2024", "--crate-type=lib",
       "--target", "x86_64-unknown-linux-gnu", "--emit=obj=-", "layout.rs"]
obj = subprocess.check_output(cmd, cwd=here)
assert obj == subprocess.check_output(cmd, cwd=here)
shoff, = unpack_from("<Q", obj, 40)
count, strings = unpack_from("<HH", obj, 60)
sections = [unpack_from("<IIQQQQ", obj, shoff+64*i) for i in range(count)]
names = sections[strings][4]
[(off, n)] = [(p, n) for name, _, _, _, p, n in sections
              if obj.startswith(b".layout\0", names+name)]
assert n == 88
model = unpack_from("<11Q", obj, off)
print("two identical objects", sha256(obj).hexdigest(), "Rust offsets", model)

decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ins = {i.address: i for i in decoder.disasm(body, start)}
assert sum(i.size for i in ins.values()) == length


def check(code, trace=False):
    def at(pc, mnemonic):
        i = code[pc]
        assert i.mnemonic == mnemonic
        if trace:
            print(hex(pc), i.bytes.hex(), mnemonic, i.op_str)
        return i.operands

    at(0x469feb9, "mov")
    at(0x469febf, "neg")
    assert at(0x469fec7, "jno")[0].imm == 0x469ffab
    assert at(0x46a00b3, "movabs")[1].imm & ((1 << 64)-1) == 1 << 63
    at(0x46a00e1, "mov")
    at(0x46a00e5, "cmp")
    assert at(0x46a00e8, "jne")[0].imm == 0x46a01a1
    for pc in (0x469fffb, 0x46a0008, 0x46a01e4):
        value, zero = at(pc, "cmp")
        assert value.size == 1 and zero.imm == 0
    for key, count, seed, step, advance, edge, wrap, mul, tag in [
        (0x469ff03, 0x469ff07, 0x469ff13, 0x469ff45, 0x469ff60, 0x469ff9e,
         0x469ffdf, 0x469ffe6, 0x469fff7),
        (0x46a00ff, 0x46a0103, 0x46a010f, 0x46a0135, 0x46a0153, 0x46a0194,
         0x46a01c9, 0x46a01d4, 0x46a01e0),
    ]:
        first = at(key, "lea")[1].mem.disp
        used = at(count, "movzx")[1]
        assert used.size == 2
        bias = at(seed, "lea")[1].mem.disp
        width = at(step, "lea")[1].mem.disp
        stride = at(advance, "add")[1].imm
        child = at(edge, "mov")[1].mem
        at(wrap-3, "cmp")
        at(wrap, "cmovae")
        at(wrap+4, "sub")
        a = at(mul, "lea")[1].mem.scale
        b = at(mul+4, "lea")[1].mem.scale
        row = 1 + (1+a)*b
        skip = at(tag, "add")[1].imm
        offsets = tuple(((6+i) % 7)*row + skip for i in (0, 1, 6))
        actual = (first, width, used.mem.disp, bias+stride, stride,
                  child.disp, child.scale, row, *offsets)
        assert actual == model
        assert (bias+stride-first)//width == 11
        assert first+11*width <= used.mem.disp and used.mem.disp+2 == bias+stride
        assert bias+12*stride == child.disp-1
        if trace:
            print("decoded", actual)


check(ins, True)
for pc, field in [(0x469ff13, "disp"), (0x46a0194, "disp"),
                  (0x469fff7, "imm"), (0x46a0153, "imm")]:
    original = ins[pc]
    damaged = bytearray(original.bytes)
    damaged[getattr(original, field+"_offset")] ^= 1
    replacement, = decoder.disasm(bytes(damaged), pc)
    try:
        check({**ins, pc: replacement})
    except AssertionError:
        print("rejected", hex(pc), replacement.op_str)
    else:
        raise ValueError(hex(pc))
