"""Recover the ordered receiver offsets and descriptor addresses from the #115 stack stores."""
import json
from rebuild import ROOTS, HERE, Target, sha, a


def recover(t, va):
    regs = {"rdi": 0}
    stack = {}
    for ins in t.disassemble(va, t.body(va)):
        if ins.mnemonic == "cmp":
            break
        if ins.mnemonic == "lea":
            dst, src = ins.operands
            base = ins.reg_name(src.mem.base)
            if not (base in ("rdi", "rip") and not src.mem.index):
                raise AssertionError()
            value = regs["rdi"] if base == "rdi" else ins.address + ins.size
            regs[ins.reg_name(dst.reg)] = value + src.mem.disp
        elif ins.mnemonic in ("add", "sub") and ins.op_str.startswith("rdi, "):
            regs["rdi"] += ins.operands[1].imm * (1 if ins.mnemonic == "add" else -1)
        elif ins.mnemonic == "mov" and "[rsp" in ins.op_str:
            dst, src = ins.operands
            if not (dst.size == 8 and not dst.mem.index and dst.mem.disp not in stack):
                raise AssertionError()
            stack[dst.mem.disp] = regs[ins.reg_name(src.reg)]
        else:
            if not (ins.mnemonic == "push" or ins.op_str.startswith("rsp, ") or
                    ins.op_str in ("al, 1", "ecx, ecx")):
                raise AssertionError((hex(ins.address), ins.op_str))
    if not (sorted(stack) == list(range(min(stack), max(stack)+8, 8))):
        raise AssertionError()
    return [(stack[k], hex(stack[k+8])) for k in range(min(stack), max(stack), 16)]


def main():
    t = Target()
    if not (sha(t.data) == a.SHA and __debug__):
        raise AssertionError()
    print("node #115", a.SHA)
    seen = set()
    for va, fde in t.fdes.items():
        if fde["end"]-va < 600:
            continue
        raw = t.body(va)
        if all(s in raw for s in (b"\xff\x53\x18", b"\xff\x53\x20", b"\x49\x83\xc5\xf0")):
            seen.add(va)
    print("FDE filter hits", len(seen), "including previously covered bodies")
    for key, r in ROOTS.items():
        va = int(key, 16)
        if not (va in seen):
            raise AssertionError()
        got = recover(t, va)
        if not (got == [(row[0], row[1]) for row in r["fields"]]):
            raise AssertionError()
        print(key, *[f"{off}@{dest}" for off, dest in got])
    # Equal-layout redirects that size/alignment alone cannot distinguish.
    row = ROOTS["0x4426b20"]["fields"]
    if not (row[2][2:5] == row[3][2:5] and row[2][5:] != row[3][5:]):
        raise AssertionError()
    if not (row[9][:2] == [96, "0x648a270"]):
        raise AssertionError()
    leaf = json.loads((HERE / "layout.json").read_text())
    leaf["0x4426b20"]["fields"][2][1] = row[3][1]
    if not (recover(t, 0x4426b20) != [(r[0], r[1]) for r in leaf["0x4426b20"]["fields"]]):
        raise AssertionError()
    print("equal-layout redirect rejected", row[2][1], row[3][1])


if __name__ == "__main__":
    main()
