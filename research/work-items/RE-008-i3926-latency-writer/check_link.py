"""Bind the #115 clocked map writer, its serializers and ownership paths."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-008-i3926-query-writers/verify.py"
spec = importlib.util.spec_from_file_location("latency_bindings", ref)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
r, p, elf, require = q.r, q.p, q.elf, q.require

PRODUCER, CLOCK, ROW = 0x5A71D90, 0x4E3DFB0, 0x50E89D0
SEQ, STEP, FLOAT = 0x5057FE0, 0x51345D0, 0x56187A0
TREE, MAP, PAIR = 0x5246190, 0x4E4EA10, 0x4E4F740
UNWRAP, NUMBER = 0x64DF830, 0x64E13D0
NAV = b"library/alloc/src/collections/btree/navigate.rs"

# Only this private verifier instance receives the latency entry points
# and the extra endpoint rules. Reuse the query probe's link checks.
q.GOT.update({NUMBER: (0x5D0E4C0, "20write_to_zmij_buffer"), UNWRAP: (0x1680C10, "13unwrap_failed")})
q.DIRECT.update({ROW: "records3put", SEQ: "11collect_seq", FLOAT: "diag..Ema",
                 STEP: "..btree..map..Iter", TREE: "..btree..map..BTreeMap",
                 MAP: "place$LT$node..diag..L1Map", PAIR: "diag..Stamp$C$node..diag..L1Map"})
q.LOCATIONS.update({0x64A3718: (NAV, 534, 47), 0x64A2068: (NAV, 161, 36), 0x64A36E8: (NAV, 600, 48)})
q.GOALS = {
    CLOCK: [0x64E0990, 0x64E0F80, r.FREE, 0x64E0020, q.LINER, ROW, 0x64E0F88, 0x14C3950,
            0x1533E80, q.E2, TREE, r.FREE, MAP, PAIR, r.RESUME, 0x64DF4C0],
    ROW: [0x64DF480, r.STAMP, SEQ, r.FREE, r.FREE, r.DROP, r.FREE, q.LINE,
          r.RES, r.RES, q.R2, 0x64DF498, r.FREE, r.RESUME],
    SEQ: [STEP, q.RAW, FLOAT]*2 + [r.RES]*4 + [STEP] + [r.RES]*6,
    STEP: [0x64A3718, UNWRAP, 0x64A2068, UNWRAP],
    FLOAT: [NUMBER, r.COPY, r.RES, r.RES],
    TREE: [r.FREE]*4 + [0x64A36E8, UNWRAP],
    MAP: [TREE, r.FREE], PAIR: [TREE, r.FREE],
    **{a: q.GOALS[a] for a in (q.RAW, r.ESC, q.LINE, r.RES, q.R2, q.GROW, q.GROW2,
                                r.DROP, q.E2, q.LINER, q.FILES, q.BUF, q.E3)},
}


def roots(funcs, app):
    names = {}
    for tag, site in (("latency", 0x171), ("latency_at", 0x27)):
        name, = [n for n in funcs if f"4diag{len(tag)}{tag}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        code = app.body(pc, obj.sh[sec][5])
        (off, callee), = [(off, p.symbol(obj.symbol(i))) for off, (kind, i, add) in
                          obj.relocations(sec).items() if kind == 4 and add == -4 and
                          "records3put" in obj.symbol(i)]
        require(off == site+1 and code[site] == 0xE8 and
                r.destination(code, pc, off) == app.symbols[callee], "caller binding")
        if tag == "latency":
            names[CLOCK] = name
        p.bind(names, ROW, callee)
        print("caller", tag, hex(site), "writer", hex(ROW))
    return names


q.roots = roots


def calls():
    """Check the selected producer and branch-specific #115 arguments."""
    for a, site, dest in ((PRODUCER, 0x70, 0x4D55B50), (PRODUCER, 0x80, CLOCK),
                          (CLOCK, 0x171, ROW), (ROW, 0x15A, SEQ),
                          (SEQ, 0x163, STEP), (SEQ, 0x1BA, q.RAW), (SEQ, 0x1ED, FLOAT),
                          (SEQ, 0x283, STEP), (SEQ, 0x2FC, q.RAW), (SEQ, 0x330, FLOAT),
                          (SEQ, 0x3D3, STEP)):
        op = {i.address: i for i in r.decode(r.body(a))}[site]
        require(op.bytes[0] == 0xE8 and r.destination(op.bytes, a+site, 1) == dest,
                f"call at {a+site:#x}")
        print("edge", hex(a+site), op.bytes.hex(), hex(dest))
    for a, points in (
        (PRODUCER, {0x63: "lea r14, [rsp + 0x58]", 0x6D: "mov rdi, r14", 0x7D: "mov rdx, r14"}),
        (ROW, {0x9B: "mov rax, qword ptr [r15 + 0x10]", 0xA2: "neg rcx", 0xA5: "jno 0xc9",
               0x155: "lea rsi, [rsp + 0x28]", 0x236: "mov byte ptr [r12 + rax], 0xa"}),
        (SEQ, {0x3F: "cmp qword ptr [rsp], 2", 0x67: "mov r15, qword ptr [rsp + 0x40]",
               0x90: "cmp qword ptr [rsp], 2", 0xD1: "lea rax, [r15 + 0x20]",
               0xDA: "lea r12, [r15 + 0x18]", 0x1AA: "mov esi, 0x2a", 0x1AF: "mov ecx, 0x14",
               0x2E9: "mov esi, 0x2a", 0x2EE: "mov ecx, 0x14"}),
        (FLOAT, {0xE: "movq xmm0, qword ptr [rdi]", 0x17: "movabs rcx, 0x7fffffffffffffff",
                 0x24: "movabs rax, 0x7ff0000000000000", 0x31: "jl 0x58",
                 0x47: "mov dword ptr [rax + rsi], 0x6c6c756e"}),
    ):
        ops = {i.address: f"{i.mnemonic} {i.op_str}" for i in r.decode(r.body(a))}
        require(points.items() <= ops.items(), f"input transfers {a:#x}")
    stores = [i.op_str.split(",")[0] for i in r.decode(r.body(ROW))
              if 0x11F <= i.address < 0x150 and i.mnemonic == "mov"]
    require(stores == [f"qword ptr [rsp + {n:#x}]" for n in range(40, 112, 8)], "nine cursor words")


def inspect(folder):
    for slot, name in q.IMPORTS.items():
        p.import_at(q.stream.target(), slot, name)
    return q.inspect(folder)
