"""RE-005 #3912. Compare tag 13's two inline loops with the isolated Rust destructor."""
from pathlib import Path
import struct
import sys

import capstone
from check import BOX, R, U, OBJ, base, frames, image

ADDR, ASSET = 0x2447f90, 0x24415c0
ALLOC, FAIL = 0x64df4a0, 0x64df830
LOC = {(600, 48): 0x642fba8, (198, 39): 0x642fc20}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def loop(ins, base_offset, out, it):
    """Check null/non-null initialization, ABI arguments, test and back edge."""
    code = [i for i in ins if i.mnemonic != "nop"]
    assert len(code) == 25
    for index, branch, dest in [(2, "je", 13), (12, "jmp", 15), (24, "jne", 20)]:
        assert code[index].mnemonic == branch and code[index].operands[0].imm == code[dest].address
    for index, register, off in [(0, "rcx", 0), (3, "rdx", 8), (4, "rax", 16)]:
        i = code[index]
        assert i.mnemonic == "mov" and i.op_str.startswith(register + ", qword ptr [")
        m = i.operands[1].mem
        reg = "rdi" if base_offset == 0 and index == 0 else "rbx"
        assert not m.index and i.reg_name(m.base) == reg and m.disp == base_offset + off
    assert code[1].op_str == "rcx, rcx" and code[1].mnemonic == "test"
    assert [i.mnemonic+" "+i.op_str for i in code[18:24]] == [
        f"lea {out}, [rsp + 0x48]", f"mov {it}, rsp", f"mov rdi, {out}",
        f"mov rsi, {it}", "call "+code[22].op_str, "cmp qword ptr [rsp + 0x48], 0"]
    return code


def objects(d):
    found = {}
    for p in d.glob("drop83.drop83.*.rcgu.o"):
        for s, b, ops in R.read_object(p)[0]:
            if "dying_next17" in s or "NetChildVaultPositionsAction$GT$17" in s:
                assert s not in found
                found[s] = b, ops, OBJ.Object(p.read_bytes())
    return found


def compare(d):
    funcs = objects(d/"n2")
    parent, = [s for s in funcs if "NetChildVaultPositionsAction" in s]
    b, ops, _ = funcs[parent]
    assert len(b) == 282 and b[9:12].hex() == "4889fb"
    assert base["boxed_route"]()["slots"][12] == "0x21dafce"
    node = {i.address: i for i in cs.disasm(image.body(BOX), BOX)}
    seq = [i for pc, i in node.items() if 0x21dafce <= pc < 0x21db013 or 0x21db30a <= pc < 0x21db3b3]
    rows = []
    for j, (lo, hi, site, dest) in enumerate([(12, 131, 0x21db336, ADDR), (131, 243, 0x21db3a6, ASSET)]):
        x = loop(cs.disasm(b[lo:hi], lo), 24*j, *(("r14", "r15") if not j else ("rbx", "r14")))
        y = loop([i for i in seq if (i.address < 0x21db343) == (j == 0)], 8+24*j, "r14", "r15")
        assert [x[k].bytes for k in (*range(5, 12), *range(13, 18))] == [
            y[k].bytes for k in (*range(5, 12), *range(13, 18))]
        assert x[22].bytes[0] == y[22].bytes[0] == 0xe8 and y[22].address == site
        off = x[22].address+1
        q, (kind, name) = ops[j]
        assert q == dict(offset=off, width=4, addend=-4, kind=4) and kind == "symbol"
        assert "dying_next17" in name and image.operand(site, 1) == dest
        body, fields, obj = funcs[name]
        target = image.body(dest)
        rel = [q for q, _ in fields]
        c = R.compare(body, target, rel)
        assert c["relocation_qualified"] and len(rel) == 8
        assert not R.compare(bytes([body[0]^1])+body[1:], target, rel)["relocation_qualified"]
        assert not U.same_text(body[:-1], bytes(len(body)), target)
        (_, text, _, cie, cfi, lsda), = [r for r in U.object_frames(obj, {len(body)}) if r[0] == name]
        assert text == body and len(lsda) == 20
        extra = U.compare(frames.get(dest), frames.read, cie, cfi, lsda)
        assert extra == 4*j
        section, = [obj.sections[i]["name"] for s, i, _, _ in obj.functions if s == name]
        refs = []
        for q, (at, typ, sym, add) in zip(rel, obj.relocations(section), strict=True):
            assert q == dict(offset=at, width=4, addend=-4, kind=typ) and add == -4
            if typ == 2:
                (zero, absolute, path, pos), = obj.relocations(sym)
                assert (zero, absolute) == (0, 1)
                record = obj.data[sym]
                _, size, line, col = struct.unpack("<QQII", record)
                ptr = LOC[line, col]
                assert image.at(ptr+8, 16) == record[8:]
                assert image.at(image.pointers[ptr], size) == obj.data[path][pos:pos+size]
                assert obj.data[path][pos:pos+size].endswith(b"/btree/navigate.rs")
            else:
                assert typ == 9 and (sym == "_rjem_sdallocx" or sym.endswith("13unwrap_failed"))
                ptr = ALLOC if sym == "_rjem_sdallocx" else FAIL
            assert image.operand(dest, at) == ptr
            refs.append((at, hex(ptr)))
        assert [int(v, 16) for _, v in refs] == [ALLOC]*4+[LOC[600, 48], FAIL, LOC[198, 39], FAIL]
        rows.append((off, hex(site), hex(dest), len(body), R.digest(body), c["raw_equal_bytes"],
                     c["equal_non_relocation_bytes"], refs, extra, lsda.hex()))
    negative = {}
    for name, (body, ops, _) in objects(d/"n1").items():
        if "dying_next17" in name:
            negative[len(body)] = (body, ops)
    assert set(negative) == {922, 834}
    raw, fields = negative[834]
    c = R.compare(raw, image.body(ASSET), [q for q, _ in fields])
    assert not c["relocation_qualified"] and c["equal_non_relocation_bytes"] == 673
    return rows, R.digest(b), [R.digest(negative[k][0]) for k in (922, 834)]


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("sets.py BUILD_A BUILD_B (assertions required)")
    a, b = map(Path, sys.argv[1:])
    assert a.resolve() != b.resolve() and R.digest(R.NODE.read_bytes()) == R.SHA
    assert (image.pointers[ALLOC], image.pointers[FAIL]) == (0x635de30, 0x1680c10)
    rows, parent, controls = compare(a)
    assert (rows, parent, controls) == compare(b)
    print("RE-005 #3912", R.SHA, "slot 13 at 0x21dafce, isolated drop", parent)
    print("Object displacement, node call, destination, size, object SHA256, raw, fixed, bindings, CFI padding, LSDA")
    for r in rows:
        print(*r)
    print("One unit: 922 vs 938, 673/802 fixed for 834", *controls)
