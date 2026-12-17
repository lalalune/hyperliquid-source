"""RE-012. Check the two vote hashes against the #115 ABCI hash invocation."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-010-node115-digest-votes"
ABCI = HERE.parent / "RE-009-node115-abci-blake3-root"
sys.path.insert(0, str(HERE.parent / "RE-012-node115-gossip-state-admission"))
from verify import SHA256, Slice, digest, load_image, project, read, require
from lanes import Lanes, STACK

SLOTS = {
    0x64df488: 0x160bee0, 0x64df510: 0x160b3a0, 0x64df518: 0x160bcd0,
    0x64e0ad0: 0x1506e40, 0x64e0af0: 0x1507680, 0x64e0ad8: 0x1536a90,
    0x64e4d08: 0x2eabb50, 0x64e7370: 0x56471b0,
}
CALLS = {
    0x2ad87fc: 0x38d2920, 0x2ad8842: 0x64e0ad0, 0x2ad8864: 0x64e0af0,
    0x2ad8bca: 0x64e7370, 0x5647226: 0x38d2920, 0x56472e4: 0x64e0ad0,
    0x283ad61: 0x38d2920, 0x294fe21: 0x38d2b00, 0x283ad71: 0x64e0ad8,
    0x294fe31: 0x64e0ad8, 0x41d4784: 0x64e4d08,
}
# (platform call, update call, finalize call, context offset)
CONTEXTS = [
    (0x38d2981, 0x38d2a23, 0x38d2a31, 0x60),
    (0x38d2b61, 0x38d2c03, 0x38d2c11, 0x60),
    (0x41c52d8, 0x41c5387, 0x41c539a, 0x90),
]
IV = bytes.fromhex("67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b")


def decode(s, md, starts):
    for start in sorted(starts):
        if start in s.code:
            continue
        _, end = s.im.exact_fde(start)
        raw = read(s.im, start, end - start)
        ops = list(md.disasm(raw, start))
        require(sum(op.size for op in ops) == len(raw), hex(start))
        s.code.update({op.address: op for op in ops})
        s.fdes[hex(start)] = dict(end=hex(end), offset=s.im.offset(start), sha256=digest(raw))


def context(s, detect, update, finish, base):
    # Compare stores relative to each hasher, including the unaligned zero
    # overlapping the chunk counter, and retain scratch stores separately.
    ops = s.span(detect, finish)
    calls = [op.address for op in ops if op.mnemonic == "call"]
    require(calls == [detect, update, finish], "unexpected call")
    require([s.ref(a) for a in calls] == [0x64df488, 0x64df510, 0x64df518], "hash functions")
    require(ops[1].mnemonic == "xorps" and ops[1].op_str == "xmm0, xmm0", "zero vector")
    i = calls[1]
    args = ops[ops.index(s.code[i])-3:ops.index(s.code[i])]
    require([op.op_str for op in args] == [f"rdi, [rsp + {base:#x}]", "rsi, r15", "rdx, r12"],
            "update arguments")
    dst = ["rsi, [rsp + 0x60]", "rdi, rbx"] if base == 0x60 else [
        "rdi, [rsp + 0x30]", "rsi, [rsp + 0x90]"]
    require([op.op_str for op in ops[ops.index(s.code[i])+1:-1]] == dst, "finalize arguments")
    writes = []
    regs = {"xmm0": "zero", "al": "platform"}
    for op in ops[2:ops.index(args[0])]:
        require(op.mnemonic in ("movaps", "movups", "mov"), hex(op.address))
        a, b = op.operands
        if a.type == cs.CS_OP_REG:
            name = op.reg_name(a.reg)
            pos = s.ref(op.address)
            require(name in ("xmm1", "xmm2") and pos == (0x457ae0 if name == "xmm1" else 0x457af0),
                    "IV reference")
            regs[name] = hex(pos)
            continue
        require(a.type == cs.CS_OP_MEM and op.reg_name(a.mem.base) == "rsp" and not a.mem.index,
                "stack store")
        if b.type == cs.CS_OP_IMM:
            require(b.imm == 0, "flags/counter")
            value = "zero"
        else:
            value = regs[op.reg_name(b.reg)]
        writes.append((a.mem.disp - base, a.size, value))
    return writes


def validate(s, encoding):
    for pc, dest in CALLS.items():
        require(s.op(pc).mnemonic == "call" and s.ref(pc) == dest, hex(pc))
    for exact in encoding.values():
        for pc, expected in exact.items():
            op = s.op(pc)
            require(op.mnemonic + " " + op.op_str == expected, hex(pc))
    for base in (0x38d2920, 0x38d2b00):
        s.span(base, base+0x13b)
        require(s.ref(base+0x36) == 0x41d4610 and s.imm(base+0x40) == -(1 << 63)+4
                and s.op(base+0x4d).mnemonic == "jne" and s.ref(base+0x4d) == base+0x13c,
                "serialization")
        require([s.op(base+i).op_str for i in (0xe, 0x11, 0x33, 0x57, 0x5c)] ==
                ["rdx, rsi", "rbx, rdi", "rsi, rsp", "r15, qword ptr [rsp + 8]",
                 "r12, qword ptr [rsp + 0x10]"], "buffer ptr and length")
    for pc, text in {
        0x2ad8764: "r13, r14", 0x2ad8bc7: "rdx, r13", 0x2ad8bb7: "rcx, [rsp + 0x350]",
        0x2ad87ec: "rdi, [rsp + 0x100]", 0x2ad87f4: "rsi, [rsp + 0x350]",
        0x2ad8838: "rcx, [rsp + 0x350]", 0x2ad885a: "rcx, [rsp + 0x100]",
        0x564721b: "rdi, [rsp + 0x148]", 0x5647223: "rsi, rsp", 0x56472d9: "rcx, [rsp + 0x148]",
        0x283ad6e: "rdx, rbp", 0x294fe2e: "rdx, rbp",
    }.items():
        require(s.op(pc).op_str == text, hex(pc))
    lanes = Lanes(s.span)
    msg = bytes(range(1, 33))
    lanes.put(STACK, 0x100, msg)
    lanes.run(0x2ad880f, 0x2ad882a)
    lanes.expect(STACK, 0x350, msg)
    stores = [context(s, *row) for row in CONTEXTS]
    require(stores[0] == stores[1] == stores[2], "different hasher state")
    require(stores[0][-4:] == [(103, 4, "zero"), (96, 8, "zero"), (107, 1, "platform"),
                               (144, 4, "zero")], "unkeyed")
    return stores[0]


def assess():
    subprocess.run([sys.executable, "-B", ABCI/"verify.py", "--self-test"], check=True)
    subprocess.run([sys.executable, "-B", OLD/"verify.py"], check=True)
    encoding = runpy.run_path(str(OLD/"verify.py"))["EXPECTED"]
    im = load_image()
    s = Slice(im)
    layout = project(s)["layouts"]
    s.chosen.clear()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    starts = set(encoding) | {im.fde(a)[0] for a in CALLS} | set(SLOTS.values())
    starts.update([0x38d2920, 0x38d2b00, 0x41c5140])
    decode(s, md, starts)
    linked = im.relative()
    for slot, addr in SLOTS.items():
        require(linked[slot] == addr, hex(slot))
    require(read(im, 0x457ae0, 32) == IV, "IV")
    stores = validate(s, encoding)
    changes = {}
    for pc in [0x2ad8bb7, 0x2ad8818, 0x56472d9, 0x38d2956, 0x38d2981,
               0x38d299d, 0x38d29ef, 0x38d2a06, 0x38d2a23, 0x38d2a31,
               0x38d2bbf, 0x38d2bed, 0x38d2c11, 0x41d4656, 0x41d4774, 0x3d51925]:
        op = s.op(pc)
        raw = bytearray(op.bytes)
        require(op.imm_size or op.disp_size, "no operand")
        raw[op.imm_offset if op.imm_size else op.disp_offset] ^= 1
        s.code[pc], = md.disasm(raw, pc)
        try:
            validate(s, encoding)
        except ValueError as err:
            changes[hex(pc)] = [raw.hex(), str(err)]
        else:
            raise AssertionError(f"undetected {pc:#x}")
        finally:
            s.code[pc] = op
    return dict(target_sha256=SHA256, capstone=cs.__version__, layouts=layout,
                fdes={hex(a):s.fdes[hex(a)] for a in sorted(starts)},
                slots={hex(a):hex(b) for a,b in SLOTS.items()}, iv=IV.hex(),
                calls={hex(a):hex(b) for a,b in CALLS.items()}, relative_stores=stores,
                controls=changes, instructions={hex(a):[s.code[a].bytes.hex(),
                    s.code[a].mnemonic+" "+s.code[a].op_str] for a in sorted(s.chosen)})


if __name__ == "__main__":
    record = assess()
    raw = json.dumps(record, indent=2) + "\n"
    path = HERE / "records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(raw)
    require(path.read_bytes() == raw.encode(), "record drift")
    print(SHA256, {key:len(record[key]) for key in
                   ("fdes", "slots", "relative_stores", "controls", "instructions")})
