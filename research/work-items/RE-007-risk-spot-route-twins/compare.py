"""RE-007 #3916. Static #115 spot routing comparison. No linking or execution."""
# SPDX-License-Identifier: MIT
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_RSP, X86_REG_RBX

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from byte_progress import compare

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [
    (0x22e7620, 0, "direct", 0x2c3a5e0, [(0x2702ec0, 0x2702fa3), (0x276e8c0, 0x276ec22)]),
    (0x22e7ad0, 16, "prefixed", 0x2c3b470, [(0x2c26ca0, 0x2c280ce), (0x2c6b3b0, 0x2c6b675)]),
]
DROP = 0x22fd980
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    ins = list(md.disasm(data, 0))
    assert sum(i.size for i in ins) == len(data)
    starts = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith("j") and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in starts
    return ins


def text(i):
    return (i.mnemonic + " " + i.op_str).rstrip()


def listing(name, data):
    print(name, len(data), sha(data))
    for i in decode(data):
        print(f"{i.address:03x} {i.bytes.hex()} {text(i)}")


def references(ins):
    for i in ins:
        if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
            yield i, i.address + i.imm_offset, 4
        elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
            assert i.mnemonic in ("call", "lea")
            yield i, i.address + i.disp_offset, 9 if i.mnemonic == "call" else 2


def dest(code, va, off):
    return va + off + 4 + struct.unpack_from("<i", code, off)[0]


def projection(ins, prefix, native):
    """Map every ordinary result store to its defining stack load."""
    call = [n for n, i in enumerate(ins) if i.mnemonic == "call"][2]
    setup = [i for i in ins[call-12:call] if i.op_str.startswith("rdi, ")]
    arg = setup[-1]
    assert text(ins[call+1]) == "add rsp, 0x10"
    if not native and prefix == 0:
        assert text(arg) == "mov rdi, rbx" and text(ins[call+2]) == "mov rax, rbx"
        return "direct sret"
    assert arg.mnemonic == "lea" and arg.operands[1].mem.base == X86_REG_RSP
    base = arg.operands[1].mem.disp
    regs, pairs = {}, []
    for i in ins[call+2:call+16]:
        assert i.mnemonic == "movaps"
        a, b = i.operands
        if b.type == X86_OP_MEM:
            assert b.mem.base == X86_REG_RSP and not b.mem.index
            regs[a.reg] = b.mem.disp - base
        else:
            assert a.type == X86_OP_MEM and a.mem.base == X86_REG_RBX and not a.mem.index
            pairs.append((a.mem.disp, regs.pop(b.reg)))
    assert sorted(pairs) == [(j, j + prefix) for j in range(0, 112, 16)] and not regs
    assert text(ins[call+16]) == "mov rax, rbx"
    return dict(stack=base, destination_source=sorted(pairs))


def routes(ins, frame, native):
    """Enumerate the acyclic normal CFG and classify protected call sites separately."""
    order = ["shortfall", "plan", "ordinary", "adjust", "reset", "bounds", "drop", "resume"]
    calls = dict(zip((i.address for i in ins if i.mnemonic == "call"), order, strict=True))
    pads = {}
    for pc, label in calls.items():
        (pad,) = [p for a, n, p, action in frame["sites"] if a <= pc < a+n and not action]
        if pad:
            pads[label] = pad
    assert set(pads) == {"shortfall", "plan", "bounds"} and len(set(pads.values())) == 1
    at = {i.address: i for i in ins}
    pad = pads["plan"]
    assert [text(at[pad]), text(at[pad+3])] == ["mov rbx, rax", "mov rdi, r12"]
    assert calls[pad+6] == "drop" and text(at[pad+11]) == "mov rdi, rbx" and calls[pad+14] == "resume"
    branches = [(ins[n-1], i) for n, i in enumerate(ins)
                if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]
    tests = [
        ("absent", "cmp qword ptr [r12], 0", "js"),
        ("planned", "cmp rcx, 3" if native else "cmp rax, 3", "jne"),
        ("out", "cmp rdi, rsi", "jae"),
        ("ordinary", "cmp ecx, 2" if native else "cmp eax, 2", "je" if native else "jne"),
        ("no_details", "cmp dil, 2" if native else "cmp cl, 2", "jne"),
        ("no_client", "cmp r11b, 1" if native else "cmp r9b, 1", "jne"),
        ("preserved", "cmp ecx, 0x1a3", "jne"),
    ]
    labels = {}
    for (prev, jump), (label, cmp, op) in zip(branches, tests, strict=True):
        assert text(prev) == cmp and jump.mnemonic == op
        labels[jump.address] = label
    assert text(at[branches[0][1].operands[0].imm]) == "xor eax, eax"
    sequence = [text(i) for i in ins]
    start = sequence.index("cmp rdi, rsi")
    assert sequence[start-2:start] == ["mov rdi, qword ptr [rbp + 0x28]", "mov rsi, qword ptr [r14 + 0xa0]"]
    assert sequence[start+2:start+7] == [
        "movzx eax, byte ptr [rbp + 0x30]", "shl rdi, 5", "add rdi, qword ptr [r14 + 0x98]",
        "xor eax, 1", "mov r8, qword ptr [rdi + rax*8]"]
    assert sequence[start+7].startswith("mov qword ptr [rsp + ") and sequence[start+7].endswith(", 2")
    paths = []

    def visit(pc, conditions, path):
        assert pc not in path
        i = at[pc]
        path = path + [pc]
        if i.mnemonic in ("ret", "ud2"):
            observed = [calls[k] for k in path if k in calls]
            expect = ["shortfall"] + ([] if conditions["absent"] else ["plan"])
            if conditions.get("planned") and not conditions["ordinary"]:
                expect += ["adjust", "reset"]
                forms = [text(at[k]) for k in path]
                for op in ["mov al, 0xc", "mov cx, 0xf1"]:
                    assert (op in forms) == (not conditions["preserved"])
                assert "mov word ptr [rbx], cx" in forms and "mov byte ptr [rbx + 2], al" in forms
            else:
                expect.append("bounds" if conditions["out"] else "ordinary")
            assert expect == observed and (i.mnemonic == "ud2") == (expect[-1] == "bounds")
            paths.append((conditions, observed))
            return
        if pc in labels:
            key = labels[pc]
            yes = key != "ordinary" or native
            visit(i.operands[0].imm, {**conditions, key: yes}, path)
            conditions = {**conditions, key: not yes}
        visit(i.operands[0].imm if i.mnemonic == "jmp" else pc+i.size, conditions, path)

    visit(0, {}, [])
    assert len(paths) == len({tuple(c.items()) for c, _ in paths}) == 14
    return sorted(paths, key=lambda pair: sorted(pair[0].items())), pads


def units(folder):
    table = {}
    for p in sorted(folder.glob("route.route.*.rcgu.o")):
        obj = u.Object(p.read_bytes())
        for names, s, off, length in obj.functions():
            for name in names:
                if name in ("route0", "route16") or "drop_in_place" in name and "Extra" in name:
                    assert off == 0 and length == len(obj.section(s)) and name not in table
                    table[name] = (obj, s)
    assert len(table) == 3
    return table


def drop(t, table):
    (symbol,) = set(table) - {"route0", "route16"}
    o, sec = table[symbol]
    code = o.section(sec)
    raw = t.body(DROP, 67)
    assert t.fdes[DROP]["end"] == DROP+67 and len(code) == 67
    assert not u.differences(o.frame(sec, 0), t.frame(DROP))
    fields = []
    assert sorted(o.relocations(sec)) == [30, 61]
    for k, (ty, sym, add) in sorted(o.relocations(sec).items()):
        assert (ty, o.symbol(sym), add) == (9, "_rjem_sdallocx", -4)
        assert code[k:k+4] == bytes(4) and dest(raw, DROP, k) == 0x64df4a0
        fields.append(dict(offset=k, kind=ty, symbol=o.symbol(sym), width=4, addend=add))
    assert t.slots[0x64df4a0] == "0x635de30"
    stats = compare(code, raw, fields)
    assert stats["relocation_qualified"]
    return symbol, code, dict(node_frame=t.frame(DROP), object_frame=o.frame(sec, 0), fields=fields,
                              source=sha(code), target=sha(raw), comparison=stats)


def check(t, table, case, symbol):
    va, prefix, ordinary, callee, callers = case
    end = t.fdes[va]["end"]
    assert end == va+1198
    raw = t.body(va, end-va)
    obj, sec = table[f"route{prefix}"]
    code = obj.section(sec)
    assert len(code) != len(raw)
    a, b = decode(raw), decode(code)
    nf, of = t.frame(va), obj.frame(sec, 0)
    assert nf["range"] == len(raw) and of["range"] == len(code)
    assert len(a) == 235 and text(a[6]) == f"sub rsp, {0x298+prefix:#x}"
    paths, np = routes(a, nf, True)
    alt, op = routes(b, of, False)
    assert paths == alt
    proj = [projection(ins, prefix, native) for ins, native in ((a, True), (b, False))]
    edges = [
        ("shortfall", 0x2bb33a0), ("plan", 0x2bb2ec0), ("rel.ro", 0x642d258),
        (ordinary, callee), ("adjust", 0x2c31c70), ("rel.ro", 0x642d240),
        ("reset", 0x2c74c60), ("rel.ro", 0x642d210), ("panic_bounds_check", 0x64df620),
        (symbol, DROP), ("_Unwind_Resume", 0x63f0a50),
    ]
    refs = []
    for (ni, j, ty), (bi, k, kind), (name, address), (loc, rel) in zip(
            references(a), references(b), edges, sorted(obj.relocations(sec).items()), strict=True):
        rt, sym, add = rel
        assert kind == rt == ty and bi.mnemonic == ni.mnemonic
        assert loc == k and add == -4 and code[k:k+4] == bytes(4)
        assert name in obj.symbol(sym) and dest(raw, va, j) == address
        ref = dict(node_pc=hex(va+ni.address), node_operand=raw[j:j+4].hex(), destination=hex(address),
                   object_pc=bi.address, offset=k, kind=rt, addend=add, symbol=obj.symbol(sym))
        if ty == 2:
            off = t._offset(".data.rel.ro", address)
            n, line, col = struct.unpack_from("<QII", t.data, off+8)
            ptr = int(t.slots[address], 16)
            pos = t._offset(".rodata", ptr)
            path = t.data[pos:pos+n].decode()
            assert (path, line, col) == {
                0x642d258: ("l1/src/spot_clearinghouse/cl_trait.rs", 637, 28),
                0x642d240: ("l1/src/spot_clearinghouse/cl_trait.rs", 626, 41),
                0x642d210: ("l1/src/spot_meta.rs", 590, 25),
            }[address]
            ref["location"] = [hex(ptr), path, line, col]
        elif ty == 9:
            assert t.slots[address] == "0x1680cbf"
            ref["slot"] = t.slots[address]
        elif name != "_Unwind_Resume":
            ref["callee_end"] = hex(t.fdes[address]["end"])
        refs.append(ref)
    for start, call in callers:
        owner = t.body(start, t.fdes[start]["end"]-start)
        i = next(i for i in md.disasm(owner, start) if i.address == call)
        assert i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == va
    record = dict(start=va, end=end, target_body_sha256=sha(raw), source_body_sha256=sha(code),
                  source_length=len(code), callers=callers, references=refs, node_frame=nf,
                  object_frame=of, unwind_differences=u.differences(of, nf), node_pads=np,
                  object_pads=op, paths=paths, projections=proj, comparison_mode="extent-mismatch")
    return code, record


def reject(label, test, *args):
    try:
        test(*args)
    except AssertionError:
        print("rejected", label)
    else:
        raise ValueError(label)


def export(name, content):
    if "--write" in sys.argv:
        (HERE/name).write_bytes(content)
    assert (HERE/name).read_bytes() == content


def main(root):
    t = u.load_target()
    builds = [units(root/d) for d in ("a", "b")]
    first, second = builds
    symbol, glue, info = drop(t, first)
    assert (symbol, glue, info) == drop(t, second)
    print("node #115", u.SHA256, "two builds")
    print("shared cleanup", info["comparison"])
    listing("target cleanup", t.body(DROP, 67))
    listing("object cleanup", glue)
    bad = bytearray(glue)
    bad[7] ^= 1
    assert not compare(bytes(bad), t.body(DROP, 67), info["fields"])["relocation_qualified"]
    print("rejected cleanup sign change")
    data = dict(target_sha256=u.SHA256, drop=info, windows=[])
    for case in CASES:
        va, prefix, _, _, _ = case
        body, rec = check(t, first, case, symbol)
        assert (body, rec) == check(t, second, case, symbol)
        raw = t.body(va, 1198)
        print(hex(va), "extent-mismatch", len(raw), len(body), rec["unwind_differences"])
        print("callers", [(hex(lo), hex(pc)) for lo, pc in rec["callers"]])
        print("projections", rec["projections"])
        print("protected", rec["node_pads"], rec["object_pads"])
        for edge in rec["references"]:
            print(edge)
        for cond, calls in rec["paths"]:
            print(cond, calls)
        listing("target", raw)
        listing("object", body)
        reject("opposite projection", projection, decode(raw), 16-prefix, True)
        reject("opposite object projection", projection, decode(body), 16-prefix, False)
        for native, code, frame in [(True, raw, rec["node_frame"]), (False, body, rec["object_frame"])]:
            for op in ("js", "jae", "xor eax, 1", "cmp ecx, 0x1a3", "mov al, 0xc"):
                i = next(i for i in decode(code) if text(i) == op or i.mnemonic == op)
                bad = bytearray(code)
                bad[i.address + (i.imm_offset-1 if op.startswith("j") else i.imm_offset)] ^= 1
                reject(("node " if native else "rust ")+op, routes, decode(bad), frame, native)
            sites = [(a, n, 0, act) for a, n, p, act in frame["sites"]]
            reject("missing cleanup", routes, decode(code), dict(frame, sites=sites), native)
        rec["path"] = f"route{prefix}.bin"
        export(rec["path"], body)
        data["windows"].append(rec)
    export("records.json", (json.dumps(data, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
