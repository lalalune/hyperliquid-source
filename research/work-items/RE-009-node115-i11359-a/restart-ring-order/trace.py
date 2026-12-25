# SPDX-License-Identifier: MIT
"""Static instruction semantics for the two owner ranges, no native target execution."""
import sys
from pathlib import Path
from hashlib import sha256
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-owner-flow"))
from flow import Image, graph, owners, node, digest

mask = (1 << 64)-1
slot = 0x64df4a0
layout = {48:(387, 809, 0x2468, 24), 40:(2035, 2230, 0x2258, 16)}


def trace(a, code, row, seen):
    width, cap, head, length, pattern = row
    pc, stop, off, delta = layout[width]
    owner, base, stack = 0x800000, 0x100000, 0x900000
    r = dict(rbp=owner, rsp=stack)
    mem = {owner+off+8*j:v for j,v in enumerate((cap, base, head, length))}
    mem[stack+112] = owner
    mem[slot] = 0x635de30
    for j in range(cap):
        q = base+j*width+delta
        mem[q] = (j+1, (j%2)*mask, 0)[pattern]
        mem[q+8] = 0x400000+128*j
    events = []
    cf = zf = of = None
    for _ in range(300):
        if pc == stop:
            assert r["rbp"] == owner
            return events
        seen.add(pc)
        i = code[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands

        def key(x):
            if x.type == X86_OP_REG:
                name = i.reg_name(x.reg)
                return "r"+name[1:] if name.startswith("e") else name
            m = x.mem
            b = a+pc if m.base == X86_REG_RIP else r[i.reg_name(m.base)]
            return (b+m.disp+(r[i.reg_name(m.index)]*m.scale if m.index else 0)) & mask

        def read(x):
            if x.type == X86_OP_IMM:
                return x.imm
            k = key(x)
            if isinstance(k, str):
                return r[k]
            if base <= k < base+width*cap and (k-base)%width == delta:
                events.append(f"v{k}")
            return mem[k]

        if op.startswith("j"):
            take = dict(jno=not of, je=zf, jne=not zf, jae=not cf, jmp=True)[op]
            if take:
                pc = args[0].imm-a
            continue
        if op == "call":
            assert read(args[0]) == 0x635de30 and r["rdx"] == 0
            events.append(f'r{r["rdi"]},{r["rsi"]}')
            for name in ("rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"):
                r.pop(name, None)
            cf = zf = of = None
            continue
        dst = key(args[0])
        if op == "mov":
            v = read(args[1])
        elif op == "lea":
            v = key(args[1])
        elif op == "xor":
            assert dst == key(args[1])
            v, cf, zf = 0, False, True
        elif op in ("cmova","cmovb"):
            if not (cf if op == "cmovb" else not cf and not zf):
                continue
            v = read(args[1])
        elif op == "neg":
            v = -read(args[0])
            of = v == -(1 << 63)
        elif op in ("cmp","sub","test"):
            x, y = map(read,args)
            v = x & y if op == "test" else x-y
            cf, zf = v < 0, v == 0
            if op != "sub":
                continue
        elif op == "dec":
            v = read(args[0])-1
            zf = v == 0
        elif op in ("add","shl"):
            x,y = map(read,args)
            v = x+y if op == "add" else x << y
        else:
            raise ValueError(op)
        (r if isinstance(dst,str) else mem)[dst] = v & mask
    raise AssertionError("loop bound")


def main():
    raw = node.read_bytes()
    assert sha256(raw).hexdigest() == digest
    print("RE-009 #115",digest)
    image = Image(raw)
    lines = sys.stdin.read().splitlines()
    rows = {tuple(map(int,s.split()[:5])):s.split()[5:] for s in lines}
    assert set(rows) == {(w,c,h,n,t) for w in layout for c in range(9)
                         for h in range(c+1) for n in range(c+1) for t in range(3)}
    for a in owners:
        f = image.frame(a)
        body = image.body(a,f["range"])
        ins, edges, _ = graph(a,body,f)
        print(hex(a), hex(f["fde"]), len(body), sha256(body).hexdigest())
        seen = set()
        for row, expected in rows.items():
            actual = trace(a,ins,row,seen)
            assert actual == expected, (row,actual,expected)
            if row[1:4] == (5,4,4):
                print(row,actual)
        for p in sorted(seen):
            i = ins[p]
            print(p,hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        print("matched",len(rows),"traces",len(seen),"instructions visited")
        for p in (583,608,2140,2160,2404,2432,2495,2512,658,2214):
            copy = bytearray(body)
            copy[p+ins[p].size-1] ^= 1
            changed, _, _ = graph(a,bytes(copy),f)
            for row, expected in rows.items():
                try:
                    if trace(a,changed,row,set()) == expected:
                        continue
                except KeyError as exc:
                    assert isinstance(exc.args[0],int)
                print("rejected",p,row)
                break
            else:
                raise AssertionError(p)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
