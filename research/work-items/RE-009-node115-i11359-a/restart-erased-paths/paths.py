# SPDX-License-Identifier: MIT
"""Compare symbolic events of three static destructor CFG slices."""
import sys
from pathlib import Path
from hashlib import sha256
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

sys.path[:0] = ["tools", str(Path(__file__).resolve().parents[1] / "restart-erased-body")]
from compare import Image, base, slot, resume, node

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
saved = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
fields = {("owner", 0x2758): "data", ("owner", 0x2760): "table",
          ("table", 0): "destructor", ("table", 8): "size", ("table", 16): "align"}


def traces(a, body, frame, verbose=True):
    ins = {i.address-a: i for i in cs.disasm(body, a)}
    assert sum(i.size for i in ins.values()) == frame["range"]
    inline = a != base
    initial = {"rbp": "owner"} if inline else {"rdi": "data", "rsi": "table"}
    first = 2278 if inline else 0
    seen = set()
    results = {}

    def walk(pc, regs, events, path, flags=None):
        while True:
            assert pc not in path
            path = path + (pc,)
            seen.add(pc)
            i = ins[pc]
            op = i.mnemonic
            args = i.op_str.split(", ")
            nxt = pc+i.size
            if op == "mov":
                src = i.operands[1]
                if src.type == X86_OP_MEM:
                    assert not src.mem.index and src.size == 8
                    value = fields[regs[i.reg_name(src.mem.base)], src.mem.disp]
                    if value not in ("table", "data"):
                        events += ("read:"+value,)
                else:
                    value = regs[args[1]]
                regs[args[0]] = value
            elif op in ("cmp", "test"):
                if op == "test":
                    assert args[0] == args[1]
                    flags = regs[args[0]]
                else:
                    flags = (regs[args[0]], regs.get(args[1], args[1]))
            elif op == "je":
                assert flags in ("data", "destructor", "size", "align")
                walk(i.operands[0].imm-a, regs.copy(), events+(flags+"=0",), path)
                events += (flags+"!=0",)
                flags = None
            elif op == "tzcnt":
                regs[args[0]] = "ctz("+regs[args[1]]+")"
                flags = None
            elif op == "xor":
                assert args == ["edx", "edx"]
                regs["rdx"] = "0"
                flags = None
            elif op in ("cmova", "cmovae"):
                assert args == ["edx", "ecx"]
                x, y = flags
                cond = ">" if op == "cmova" else ">="
                regs["rdx"] = f"({x}{cond}{y}?{regs['rcx']}:{regs['rdx']})"
            elif op == "pop":
                assert args[0] in saved
                regs.pop(args[0], None)
            elif op in ("push", "add"):
                assert (op == "push" and args[0] in saved) or args == ["rsp", "0x78"]
            elif op == "call" and args == ["rax"]:
                assert regs["rax"] == "destructor" and regs["rdi"] == "data"
                lo, size, pad, action = [r for r in frame["sites"] if r[0] <= nxt-1 < sum(r[:2])][0]
                assert (lo,size,pad,action) == ((2305,5,2544,0) if inline else (24,5,82,0))
                regs = {k:v for k,v in regs.items() if k in saved}
                walk(pad, dict(regs, rax="exception"), events+("drop(data):unwind",), path)
                events += ("drop(data):return",)
                flags = None
            elif op in ("call", "jmp") and i.operands[0].type == X86_OP_MEM:
                assert i.operands[0].mem.base == X86_REG_RIP and i.address+i.size+i.disp == slot
                events += ((op, regs["rdi"], regs["rsi"], regs["rdx"]),)
                if op == "jmp":
                    break
                regs = {k:v for k,v in regs.items() if k in saved}
                flags = None
            elif op == "call":
                assert i.operands[0].imm == resume and regs["rdi"] == "exception"
                events += ("resume(exception)",)
                break
            else:
                assert op == "ret"
                events += ("ret",)
                break
            pc = nxt
        assert events not in results
        results[events] = path

    walk(first, initial, (), ())
    if verbose:
        print("VA FDE extent LSDA", hex(a), hex(frame["fde"]), frame["range"], hex(frame["lsda_va"]))
        for n in sorted(seen):
            i = ins[n]
            print(n, hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str.rstrip() or "-")
        for events, path in results.items():
            print(path, events)
    return results.keys()


def main():
    raw = node.read_bytes()
    digest = sha256(raw).hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-009 #115", digest)
    image = Image(raw)
    for a in (base, 0x18802e0, 0x4854da0):
        f = image.frame(a)
        body = raw[a-4096:a-4096+f["range"]]
        if a != base:
            assert f["range"] == 3451
            ins = {i.address-a:i for i in cs.disasm(body,a)}
            for offset, operands in [(14, "rbp, rdi"), (400, "qword ptr [rsp + 0x70], rbp"),
                                     (576, "rbp, qword ptr [rsp + 0x70]"),
                                     (2133, "rbp, qword ptr [rsp + 0x70]")]:
                i = ins[offset]
                assert i.mnemonic == "mov" and i.op_str == operands
                print("owner", hex(i.address), i.bytes.hex(), i.mnemonic, operands)
            for n in range(2242, 2278, 12):
                i, j = ins[n], ins[n+7]
                assert i.mnemonic == "lea" and i.op_str.startswith("rdi, [rbp + ")
                assert j.mnemonic == "call" and j.size == 5
                for k in (i,j):
                    print("prior", hex(k.address), k.bytes.hex(), k.mnemonic, k.op_str)
        got = traces(a, body, f)
        if a == base:
            ref = got
            assert len(ref) == 7
            continue
        assert got == ref
        for at, old, new in [(2308+2+3, 8, 16), (2547+3, 8, 16),
                             (2544+31, 0x47, 0x43)]:
            bad = bytearray(body)
            assert bad[at] == old, (at, bad[at])
            bad[at] = new
            assert traces(a, bytes(bad), f, False) != ref
            print("rejected", hex(a+at), hex(old), hex(new))
        print("matched", hex(a), len(got))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
