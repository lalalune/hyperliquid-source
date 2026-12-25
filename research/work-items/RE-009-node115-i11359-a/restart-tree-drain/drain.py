# SPDX-License-Identifier: MIT
"""Follow two restart sentinel paths across their actual iterator calls."""
import sys
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-owner-flow"))
from flow import Image, cs, node, owners, digest

owner, stack, slot = 0x800000, 0x900000, 0x64df4a0
release = 0x635de30
cases = [(0,0), (1,0), (2,0), (12,0), (2,1), (3,2), (2,3), (2,8), (2,9)]


def fixture(fan, height, values):
    # Recursive inorder reference, with each node released after its last child.
    mem = {slot:release}
    expected = []
    count = serial = 0

    def build(h, parent, edge):
        nonlocal count, serial
        serial += 1
        addr = 0x1000000 + serial*1024
        mem[addr] = parent
        mem[addr+492] = edge
        mem[addr+494] = fan-1
        for j in range(fan):
            if h:
                mem[addr+496+8*j] = build(h-1, addr, j)
            if j < fan-1:
                expected.append(("yield",addr,h,j))
                count += 1
                n = count if count%3 else 0
                ptr = 0x4000000+count*4096
                if values:
                    mem[addr+8+24*j] = n
                    mem[addr+16+24*j] = ptr
                    if n:
                        expected.append(("free",ptr,n))
        expected.append(("free",addr,592 if h else 496))
        return addr

    root = build(height,0,0) if fan else 0
    if not root:
        mem.update({stack+j:0xbad for j in (16,24,32)})
    off = 0x2468 if values else 0x2488
    for j,x in enumerate((1 << 63,root,height,count)):
        mem[owner+off+8*j] = x
    expected.append(("end",))
    return mem, expected


def run(a, helper, code, fan, height, values, visited):
    mem, expected = fixture(fan,height,values)
    events = []
    pc, stop = (a+387,a+809) if values else (a+809,a+995)
    r = dict(rbp=owner,rsp=stack)
    zf = cf = of = None
    ret = None
    for _ in range(150000):
        if pc == stop:
            assert ret is None and r["rsp"] == stack and r["rbp"] == owner
            assert mem[stack+72] == mem[stack+8] == 0
            assert events == expected
            return events
        visited.add(pc)
        i = code[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands

        def key(x):
            if x.type == X86_OP_REG:
                s = i.reg_name(x.reg)
                if s.startswith("e"):
                    return "r"+s[1:]
                return s.rstrip("dw") if s.startswith("r") else s
            m = x.mem
            b = pc if m.base == X86_REG_RIP else r[i.reg_name(m.base)]
            return b+m.disp+(r[i.reg_name(m.index)]*m.scale if m.index else 0)

        def read(x):
            if x.type == X86_OP_IMM:
                return x.imm
            k = key(x)
            return (r if isinstance(k,str) else mem)[k] % (1 << (8*x.size))

        def clobber():
            for name in ("rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"):
                r.pop(name,None)

        if op == "nop":
            continue
        if op == "call":
            target = read(args[0])
            if target == helper:
                assert ret is None and (r["rdi"],r["rsi"]) == (stack+80,stack+8)
                ret, pc = pc, target
                r["rsp"] -= 8
                r["rax"] = 0  # unused push for alignment
            else:
                assert target == release and r["rdx"] == 0
                events.append(("free",r["rdi"],r["rsi"]))
                clobber()
            continue
        if op == "ret":
            pc, ret = ret, None
            r["rsp"] += 8
            clobber()
            if mem[stack+80]:
                events.append(("yield",mem[stack+80],mem[stack+88],mem[stack+96]))
            else:
                events.append(("end",))
            continue
        if op == "push":
            r["rsp"] -= 8
            mem[r["rsp"]] = r.get(key(args[0]),0)
            continue
        if op.startswith("j"):
            if dict(je=zf,jne=not zf,jb=cf,jae=not cf,jno=not of,jmp=True)[op]:
                pc = args[0].imm
            continue
        dst = key(args[0])
        if op == "pop":
            v = mem[r["rsp"]]
            r["rsp"] += 8
        elif op in ("mov","movabs","movzx","movups","cmove"):
            if op == "cmove" and not zf:
                continue
            v = read(args[1])
            if op == "movups":
                assert v == 0
                mem[dst+8] = 0
        elif op == "lea":
            v = key(args[1])
        elif op in ("xor","xorps"):
            assert dst == key(args[1])
            v = 0
            if op == "xor":
                cf,zf = False,True
        elif op == "neg":
            v = -read(args[0])
            of = v == -(1 << 63)
        elif op in ("inc","dec"):
            v = read(args[0])+(1 if op == "inc" else -1)
            zf = v == 0
        elif op in ("test","cmp","and","add","sub"):
            x,y = map(read,args)
            v = x & y if op in ("test","and") else x+y if op == "add" else x-y
            cf,zf = v < 0, v == 0
            if op in ("test","cmp"):
                continue
        else:
            raise ValueError(hex(i.address),op)
        (r if isinstance(dst,str) else mem)[dst] = v % (1 << (args[0].size*8))
    raise AssertionError("step bound")


def main():
    raw = node.read_bytes()
    assert sha256(raw).hexdigest() == digest
    print("RE-009 #115",digest)
    rel = [s.split() for s in check_output(["readelf","-Wr",node],text=True).splitlines()
           if s.startswith("00000000064df4a0 ")]
    assert len(rel)==1 and rel[0][2:] == ["R_X86_64_RELATIVE","635de30"]
    print(rel)
    im = Image(raw)
    for a,h in zip(owners,(0x24432e0,0x51dcf80)):
        code, seen = {}, set()
        for b,size in ((a,3451),(h,938)):
            f = im.frame(b)
            assert f["range"] == size
            data = im.body(b,size)
            print(hex(b),hex(f["fde"]),size,sha256(data).hexdigest())
            ins = list(cs.disasm(data,b))
            assert sum(i.size for i in ins) == size
            code.update((i.address,i) for i in ins)
        for values in (True,False):
            for fan,height in cases:
                events = run(a,h,code,fan,height,values,seen)
                print(values,fan,height,len(events),sha256(str(events).encode()).hexdigest())
                if (fan,height) == (2,1):
                    print(events)
        for p in sorted(seen):
            i = code[p]
            print(hex(p),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        print("visited helper bytes",sum(code[p].size for p in seen if p>=h))
        for b,k in ((a,708),(a,794),(a,982),(a,761),(h,226),(h,496),
                    (h,250),(h,277),(h,539),(h,681)):
            i = code[b+k]
            buf = bytearray(i.bytes)
            buf[-1] ^= 1
            alt = dict(code)
            alt[b+k] = next(cs.disasm(bytes(buf),b+k))
            for values in (True,False):
                try:
                    run(a,h,alt,3,0 if k == 277 else 2,values,set())
                except (AssertionError,KeyError):
                    print("rejected",hex(b+k),values)
                    break
            else:
                raise AssertionError(k)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
