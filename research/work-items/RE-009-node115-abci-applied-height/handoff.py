"""RE-009 #3923. Reaching definitions for the argument of the applied-height check."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import verify as v

PARENT = 0x2d23610
END = 0x2d2561c
ARGS = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-O",
        "--emit=obj", "-Coverflow-checks=yes", "handoff.rs"]


def flow(data):
    c = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    c.detail = True
    code = {i.address: i for i in c.disasm(data, PARENT)}
    assert sum(i.size for i in code.values()) == END-PARENT and len(code) == 1580
    pred = {p: set() for p in code}
    for pc, i in code.items():
        if i.mnemonic not in ("ret", "jmp", "ud2") and pc+i.size in code:
            pred[pc+i.size].add(pc)
        if i.mnemonic.startswith("j"):
            assert i.operands[0].type == cs.CS_OP_IMM
            pred[i.operands[0].imm].add(pc)
    # Ignore padding and exceptional entries without a normal path from entry.
    live = {PARENT}
    while True:
        step = live | {k for k, edges in pred.items() if edges & live}
        if step == live:
            break
        live = step
    assert len(live) == 1390
    pred = {k: edges & live for k, edges in pred.items() if k in live}
    edges = []

    def defines(ins, subject):
        if isinstance(subject, str):
            writes = {ins.reg_name(r) for r in ins.regs_access()[1]}
            if subject == "rsi":
                return ins.mnemonic == "call" or bool(writes & {"rsi", "esi", "si", "sil"})
            return any(r.startswith(subject) for r in writes)
        assert ins.mnemonic not in ("push", "pop")
        if ins.mnemonic != "call":
            assert cs.x86.X86_REG_RSP not in ins.regs_access()[1]
        for op in ins.operands:
            if op.type != cs.CS_OP_MEM or op.mem.base != cs.x86.X86_REG_RSP:
                continue
            if op.access & cs.CS_AC_WRITE:
                assert not op.mem.index
                if op.mem.disp < subject+8 and op.mem.disp+op.size > subject:
                    return True
        return False

    def check(pc, subject, *expected):
        todo, seen, defs = [pc], set(), set()
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            assert pred[cur], hex(cur)
            for x in pred[cur]:
                if defines(code[x], subject):
                    defs.add(x)
                else:
                    todo.append(x)
        assert defs == set(expected), (hex(pc), defs)
        edges.append([hex(pc), subject, len(seen), list(map(hex, sorted(defs)))])

    check(0x2d242e5, "r13", 0x2d24240)
    check(0x2d24240, 0x148, 0x2d23944)
    check(0x2d23944, "r12", 0x2d23624)
    check(0x2d242f5, 0x1f0, 0x2d23b0d)
    check(0x2d23b0d, "rsi", 0x2d23ada)
    check(0x2d23ada, "r12", 0x2d23ac3, 0x2d23624)
    check(0x2d23ac3, 0x148, 0x2d23944)
    check(0x2d24302, 0x230, 0x2d23748)
    check(0x2d23744, "r12", 0x2d23624)
    anchors = {
        0x2d23624: "mov r12, rsi",
        0x2d23744: "mov rcx, qword ptr [r12]",
        0x2d23748: "mov qword ptr [rsp + 0x230], rcx",
        0x2d23750: "cmp rcx, 2",
        0x2d23944: "mov qword ptr [rsp + 0x148], r12",
        0x2d23ac3: "mov r12, qword ptr [rsp + 0x148]",
        0x2d23ada: "lea rsi, [r12 + 0x450]",
        0x2d23b0d: "mov qword ptr [rsp + 0x1f0], rsi",
        0x2d24240: "mov r13, qword ptr [rsp + 0x148]",
        0x2d242de: "call 0x236eaa0",
        0x2d242e3: "xor edx, edx",
        0x2d242e5: "cmp dword ptr [r13], 2",
        0x2d242ea: "sete dl",
        0x2d242ed: "lea rdi, [rsp + 0x1a0]",
        0x2d242f5: "mov rsi, qword ptr [rsp + 0x1f0]",
        0x2d242fd: "call 0x22ed900",
        0x2d24302: "cmp dword ptr [rsp + 0x230], 2",
        0x2d2430e: "call 0x150bfd0",
        0x2d24323: "call 0x150bfd0",
        0x2d2432b: "mov rax, qword ptr [r13 + 0x450]",
        0x2d24332: "mov rax, qword ptr [rax + 0x28]"}
    facts = []
    previous = None
    for pc, expected in anchors.items():
        ins = code[pc]
        assert ins.mnemonic+" "+ins.op_str == expected, (hex(pc), ins.op_str)
        facts.append([hex(pc), ins.bytes.hex(), expected])
        if 0x2d242e3 <= pc <= 0x2d24302:
            assert pred[pc] == {previous} and previous+code[previous].size == pc
        previous = pc
    return dict(edges=edges, anchors=facts, reachable=len(live), instructions=len(code))


def compile_probe(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"handoff.rs").write_text(src)
        subprocess.run(ARGS, cwd=root, check=True)
        o = v.d.Object((root/"handoff.o").read_bytes())
    (s, ix, offset, size), = [row for row in o.functions if row[0] == "handoff"]
    sec = o.sections[ix]["name"]
    b = o.data[sec]
    assert offset == 0 and size == len(b)
    pos, info, add = struct.unpack("<QQq", o.data[".rela"+sec])
    field = [pos, info & 0xffffffff, o.symbols[info >> 32][0], add]
    return b, field


def main(args):
    node = v.d.read_target(args.target.read_bytes())
    assert node.exact_fde(PARENT) == (PARENT, END)
    p = node.offset(PARENT)
    data = node.blob[p:p+END-PARENT]
    report = flow(data)
    print("RE-009 #3923 node #115", v.d.SHA, "Capstone", cs.__version__)
    print(*ARGS)
    src = (v.HERE/"handoff.rs").read_text()
    obj, field = compile_probe(src)
    assert (obj, field) == compile_probe(src)
    assert obj.hex() == "488d865004000031d2833e020f94c24889c6ff2500000000"
    assert field == [20, 9, "worker", -4]
    print("whole caller", len(data), "vs object", len(obj), "unmatched", field)
    control, cf = compile_probe(src.replace("tag: u32", "tag: u64").replace("0x44c", "0x448"))
    assert control[:7] == obj[:7] and control[7:16].hex() == "31d248833e020f94c2"
    print("wide control", len(control), cf, "normal graph", report["reachable"], "instructions")
    words = [0, 1, 2, 3, 258, 2**32+2, 2**64-1]
    pairs = [[old, now, old == 2, old % 2**32 == 2, now % 2**32 == 2]
             for old in words for now in words]
    assert any(a != b for _, _, a, b, c in pairs)
    assert any(b != c for _, _, a, b, c in pairs)
    for pc in (0x2d23948, 0x2d23add, 0x2d24244, 0x2d242e9, 0x2d242eb, 0x2d242fe):
        bad = bytearray(data)
        bad[pc-PARENT] ^= 1
        try:
            flow(bad)
        except (AssertionError, KeyError):
            continue
        raise ValueError(hex(pc))
    print("six changes rejected, saved/live predicate combinations", len(pairs))
    report.update(va=hex(PARENT), end=hex(END), target=v.d.SHA, native_sha256=v.d.digest(data),
                  object_hex=obj.hex(), field=field, control_hex=control.hex(), control_field=cf,
                  predicates=pairs)
    path = v.HERE/"handoff.json"
    raw = json.dumps(report, indent=2, sort_keys=True)+"\n"
    if args.write:
        path.write_text(raw)
    assert path.read_text() == raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args())
