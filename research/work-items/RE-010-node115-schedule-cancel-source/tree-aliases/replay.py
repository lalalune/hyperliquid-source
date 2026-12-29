"""RE-010. Enumerate ABI pointer states through both dying_next CFGs."""
import contextlib
import io
import runpy
from pathlib import Path
from capstone.x86 import X86_OP_MEM, X86_OP_REG

nav = Path(__file__).resolve().parent.parent / "tree-navigation"
with contextlib.redirect_stdout(io.StringIO()) as log:
    n = runpy.run_path(str(nav / "replay.py"))
assert log.getvalue() == (nav / "trace.txt").read_text(encoding="utf-8")
va = n["va"]
print("node115", n["base"]["digest"], "probe", n["base"]["sha"](n["base"]["expected"]))

def full(r):
    if r.startswith("e"):
        return "r"+r[1:]
    return r.rstrip("dw") if r.startswith("r") else r

def trace(code):
    ins = {i.address: i for i in n["decoder"].disasm(bytes(code), va)}
    assert sum(i.size for i in ins.values()) == 938
    work = [(va, (("rdi", "O", 0), ("rsi", "C", 0)))]
    seen, events, touched = set(), set(), set()
    while work:
        pc, state = work.pop()
        if (pc, state) in seen:
            continue
        seen.add((pc, state))
        a = {r:(k,d) for r,k,d in state}
        i = ins[pc]
        m, ops = i.mnemonic, i.operands
        if m == "nop":
            work.append((pc+i.size, state))
            continue
        reads, writes = i.regs_access()
        used = {full(i.reg_name(r)) for r in reads} & a.keys()
        allowed = set()
        copy = None
        for j, op in enumerate(ops):
            if op.type != X86_OP_MEM:
                continue
            b = i.reg_name(op.mem.base)
            assert not op.mem.segment and i.reg_name(op.mem.index) not in a
            if b == "rsp":
                assert not op.mem.index and not op.mem.disp and op.size == 8 and m == "mov"
                if j:
                    copy = a["slot"]
                else:
                    a["slot"] = a[i.reg_name(ops[1].reg)]
                events.add((pc, "spill", str(a["slot"])))
            if b not in a:
                continue
            assert not op.mem.index
            allowed.add(b)
            k, d = a[b]
            d += op.mem.disp
            if m == "lea":
                copy = (k,d)
            else:
                end = d+op.size
                assert 0 <= d and (end <= 24 if k == "O" else
                                   end <= 32 or 64 <= d < end <= 72)
                assert op.access in (1,2)
                mode = "RW"[op.access-1]
                # Capstone 5.0.7 marks the 0F 11 store operand as read.
                if m == "movups":
                    assert j == 0 and i.bytes.hex() == "0f1100"
                    mode = "W"
                touched.add((pc,k,mode,d,end))
                events.add((pc, mode, f"{k}[{d},{end})"))
        if m == "mov" and ops[1].type == X86_OP_REG:
            r = i.reg_name(ops[1].reg)
            if r in a:
                assert ops[1].size == 8
                allowed.add(r)
                if ops[0].type == X86_OP_REG:
                    copy = a[r]
                else:
                    assert i.reg_name(ops[0].mem.base) == "rsp"
        if m == "xor" and ops[0].reg == ops[1].reg:
            allowed.add(full(i.reg_name(ops[0].reg)))
        assert used <= allowed, (hex(pc), used, allowed)
        for r in writes:
            name = i.reg_name(r)
            if full(name) in a:
                assert name == full(name) or name.startswith("e") or name.endswith("d")
            a.pop(full(name), None)
        if copy:
            assert ops[0].type == X86_OP_REG and ops[0].size == 8
            dest = i.reg_name(ops[0].reg)
            a[dest] = copy
            events.add((pc, dest, str(copy)))
        if m == "call":
            panic = i.size == 6 and pc+i.size+i.disp == n["fail"]
            assert not (set(["rdi"] if panic else ["rdi","rsi","rdx"]) & a.keys())
            events.add((pc, "call", str(sorted(a.items()))))
            for r in "rax rcx rdx rsi rdi r8 r9 r10 r11".split():
                a.pop(r, None)
        if m == "add" and i.op_str == "rsp, 8":
            a.pop("slot", None)
        after = tuple(sorted((r,k,d) for r,(k,d) in a.items()))
        if m.startswith("j"):
            work.append((ops[0].imm, after))
        if m not in ("jmp","ret","ud2"):
            work.append((pc+i.size, after))
        if m == "ret":
            assert "rax" not in a
    assert {pc for pc,_ in seen} == set(ins)
    return ins, seen, events, touched

for label, code in (("target",n["body"]), ("placed",n["placed"])):
    ins, seen, events, touched = trace(code)
    print(label, "instructions",len(ins),"reachable",len({pc for pc,_ in seen}),"states",len(seen))
    for pc, role, info in sorted(events):
        i = ins[pc]
        print(pc-va, i.bytes.hex(), i.mnemonic, i.op_str, role, info)
    footprint = sorted((k,m,d,e) for _,k,m,d,e in touched)
    print("sites",len(touched),footprint)
    if label == "target":
        expected = footprint
    else:
        assert footprint == expected
    for pc,old,new in [(0x244b6ee,0x40,0x20),(0x244b718 if label=="placed" else 0x244b81b,16,24),
                       (0x244b8eb if label=="placed" else 0x244b91b,0x24,0x2c)]:
        mutant = bytearray(code)
        off = pc-va+ins[pc].size-1
        assert mutant[off] == old
        mutant[off] = new
        try:
            trace(mutant)
        except AssertionError:
            print("rejected",pc-va,hex(old),hex(new))
        else:
            raise AssertionError(pc)
