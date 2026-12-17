"""Static arithmetic slices with abstract ledger lookups. MIT."""
from collections import Counter
import itertools
from pathlib import Path
import struct
import sys

q = Path(__file__).resolve().parent
d = q.parent
sys.path.insert(0, str(d / "secondary-entry"))
from replay import compare
from check import v, decode, edge, rel
from capstone import CS_OP_REG, CS_OP_IMM, CS_OP_MEM

assert v.fde(0x3c1ae50) == (0x3c1ae50,0x3c1b378)
body = {}
for lo, hi in [(0x3c1af3a,0x3c1af5c),(0x3c1af6d,0x3c1afe2),
               (0x3c1b04b,0x3c1b0a8),(0x3c1b103,0x3c1b121),(0x3c1b32c,0x3c1b378)]:
    body.update(decode(lo,hi))
assert body[0x3c1af3a].op_str == body[0x3c1b103].op_str == "0x3f14bc0"
hooks = {0x3c1af76:"ProtocolAdd",0x3c1b056:"RebateSubtract",0x3c1b070:"ProtocolSubtract",
         0x3c1b08f:"NetAdd",0x3c1b335:"PaidAdd",0x3c1b35c:"CreditAdd"}
for pc in hooks:
    edge(body[pc], 0x64e4ea8, 0x4524e40)
assert v.fde(0x4524e40) == (0x4524e40,0x4524fb1)
hook = decode(0x4524e40,0x4524fb1)
assert hook[0x4524ec4].mnemonic == "ret"
for addr in (0x6487460,0x6487478):
    p, reloc = rel[addr]
    buf = v.read(addr,24)
    length,line,col = struct.unpack_from("<QII",buf,8)
    print(hex(addr),reloc,buf.hex(),v.read(p,length),line,col)

mask = 2**64-1
slots = (0x2028,0x2020,0x2018,0x3008)
hits = Counter()
visited = set()
branches = set()


def project(buf, initial):
    mem = dict(zip(slots,initial))
    mem.update({0x1000+k:struct.unpack_from("<Q",buf,k)[0] for k in range(0,120,8)})
    reg = dict(rax=0x2000,r15=0x1000,rsp=0x4000)
    pc = 0x3c1af3f
    cf = zf = None
    events = []

    def snapshot():
        return ",".join(str(mem[k]) for k in slots)

    for _ in range(120):
        if pc in (0x3c1af5c,0x3c1b121):
            return "".join(events)+"Ok(()) "+snapshot()
        if pc == 0x3c1afe2:
            # Abstract the primary address lookup through its return in RAX.
            reg = dict(rax=0x3000,rsp=0x4000)
            pc = 0x3c1b108
        visited.add(pc)
        i = body[pc]
        op = i.mnemonic
        args = i.operands
        nxt = pc+i.size

        def place(a):
            if a.type == CS_OP_REG:
                return reg, i.reg_name(a.reg)
            assert a.type == CS_OP_MEM and not a.mem.index
            base = i.reg_name(a.mem.base)
            return mem, (nxt if base == "rip" else reg[base])+a.mem.disp

        def read(a):
            if a.type == CS_OP_IMM:
                return a.imm & mask
            bank,k = place(a)
            return bank[k] % (1 << (8*a.size))

        if op.startswith("j"):
            take = dict(jb=cf,jae=not cf,je=zf,jne=not zf,jmp=True)[op]
            assert take is not None
            branches.add((pc,take))
            if take:
                nxt = read(args[0])
        elif op == "call":
            assert reg["rdi"] == 0
            assert reg["rsi"] == (0x6487478 if hooks[pc].endswith("Subtract") else 0x6487460)
            hits[hooks[pc]] += 1
            events.append(hooks[pc]+"@"+snapshot()+" ")
            for k in ("rax","rcx","rsi","rdi"):
                reg.pop(k,None)
            cf = zf = None
        elif op == "xor":
            assert i.op_str in ("edi, edi","ebx, ebx")
            reg["r"+i.op_str[1:3]] = 0
            cf,zf = False,True
        else:
            dest, k = place(args[0])
            if op == "lea":
                dest[k] = place(args[1])[1]
            elif op == "mov":
                dest[k] = read(args[1])
            elif op == "cmovae":
                assert cf is not None
                if not cf:
                    dest[k] = read(args[1])
            else:
                assert op in ("cmp","add","sub")
                a,b = map(read,args)
                value = a+b if op == "add" else a-b
                cf,zf = not 0 <= value <= mask, (value & mask) == 0
                if op != "cmp":
                    dest[k] = value & mask
        pc = nxt
    raise AssertionError("loop")


from native import Image, evaluate
image = Image()


def scale(words):
    return evaluate(image, [struct.pack("<15Q", *words).hex(), 165])[0]


cases = []
for tag,gross,rebate,protocol,paid in itertools.product(
        [0,1,2**32+1], [0,1,2,3,mask//100], [0,1,2], [0,1,mask//100], [0,1,mask//100]):
    w = [tag,paid]+[0]*10+[gross,rebate,protocol]
    exit_code, output = scale(w)
    assert exit_code == "R"
    buf = bytes.fromhex(output.replace("?", "0"))
    for initial in [(0,1,2,3), (mask,)*4, (mask-100,)*4, (mask-99,)*4,
                    (0,mask,0,mask),(mask,0,mask,0)]:
        cases.append((w+list(initial),project(buf,initial)))

for pos,kind in [(12,"First"),(13,"First"),(1,"First"),(8,"Inner"),(14,"Last")]:
    w = [1]*15
    w[pos] = mask//100+1
    assert scale(w)[0] == {"First":"A","Inner":"I","Last":"L"}[kind]
    cases.append((w+[1,2,3,4],f"Err({kind}Diagnostic) 1,2,3,4"))
image.close()
assert set(hits) == set(hooks.values())
print("hits",dict(hits),"visited",len(visited))
print("unvisited", [hex(k) for k in sorted(set(body)-visited)])
print("one-sided", [hex(k) for k in sorted(visited) if body[k].mnemonic.startswith("j")
                     and body[k].mnemonic!="jmp" and len([x for x,t in branches if x==k])!=2])
print("cascade",next(x for x in cases if x[1].count("@")==5 and x[0][-1]==mask-99))
print("prior stores",next(x for x in cases if "CreditAdd" in x[1] and x[0][-2]==0 and x[0][12]==3))
compare(q,cases,"report(ProtocolSubtract, *words);",
        "if gross >= rebate { report(ProtocolSubtract, *words); }")
