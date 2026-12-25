# SPDX-License-Identifier: MIT
"""Static replay for restart +0x24a8. Walker adapted from ../restart-tree-drain/drain.py."""
import sys
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-owner-flow"))
from flow import Image, cs, node, owners, digest

owner, stack, slot = 0x800000, 0x900000, 0x64df4a0
release = 0x635de30


def fixtures():
    mem, events = {}, []
    for line in sys.stdin:
        op, *fields = line.split()
        v = list(map(int, fields))
        if op == 'm':
            assert v[0] not in mem
            mem[v[0]] = v[1]
        elif op == 'end':
            root, height, count, fan, phase = v
            for j,x in enumerate((1 << 63, root, height, count)):
                mem[owner+0x24a8+8*j] = x
            if not root:
                mem.update({stack+j:0xbad for j in (16,24,32)})
            mem[slot] = release
            events.append(('end',))
            yield (fan,height,phase), (mem,events)
            mem, events = {}, []
        else:
            assert op in ('yield','free')
            events.append((op,*v))
    assert not mem and not events


def run(a, helper, code, fixture, visited):
    mem, expected = fixture
    mem = mem.copy()
    events = []
    pc, stop = a+995, a+1264
    r = dict(rbp=owner, rsp=stack, r12=code[a+809].operands[1].imm % (1<<64))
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
        elif op == "shl":
            v = read(args[0]) << read(args[1])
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


def image():
    raw = node.read_bytes()
    assert sha256(raw).hexdigest() == digest
    print("RE-009 #115",digest)
    rel = [s.split() for s in check_output(["readelf","-Wr",node],text=True).splitlines()
           if s.startswith("00000000064df4a0 ")]
    assert len(rel)==1 and rel[0][2:] == ["R_X86_64_RELATIVE","635de30"]
    print(rel)
    return Image(raw)


def decode(im,a,h,size):
    code = {}
    for b,n in ((a,3451),(h,size)):
        f = im.frame(b)
        assert f["range"] == n
        data = im.body(b,n)
        print(hex(b),hex(f["fde"]),n,sha256(data).hexdigest())
        ins = list(cs.disasm(data,b))
        assert sum(i.size for i in ins) == n
        code.update((i.address,i) for i in ins)
    assert code[a+809].mnemonic == 'movabs' and code[a+809].op_str == 'r12, 0x8000000000000000'
    return code


def report(code,seen,h):
    for p in sorted(seen):
        i = code[p]
        print(hex(p),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    print("visited helper bytes",sum(code[p].size for p in seen if p>=h))


def mutate(code,p):
    buf = bytearray(code[p].bytes)
    buf[-1] ^= 1
    return {**code,p:next(cs.disasm(bytes(buf),p))}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    im = image()
    cases = dict(fixtures())
    assert len(cases) == 37
    for a,h in zip(owners,(0x2444fa0,0x51e06d0)):
        code = decode(im,a,h,938)
        seen = {a+809}
        for key,fixture in cases.items():
            events = run(a,h,code,fixture,seen)
            print(key,len(events),sha256(str(events).encode()).hexdigest())
            if key == (3,2,0):
                print(events)
        report(code,seen,h)
        for p in [a+k for k in (1159,1205,1216,1221,1226,1230,1234,1249)] + [
                h+k for k in (212,281,286,532,543,681)]:
            alt = mutate(code,p)
            for key in ((3,2,0),(12,0,0)):
                try:
                    run(a,h,alt,cases[key],set())
                except (AssertionError,KeyError):
                    print("rejected",hex(p),key)
                    break
            else:
                raise AssertionError(hex(p))
