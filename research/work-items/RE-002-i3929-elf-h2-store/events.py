"""Recover stack arguments across the Ptr::deref call on normal return."""
from collections import defaultdict, deque
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

SP = -0x100000
STREAM = -0x200000


def live_in(code, start, reg):
    # Find an unbroken callee-saved definition on a predecessor path.
    assert reg in ("r12","r15")
    pred = defaultdict(list)
    ins = {i.address:i for i in code}
    for a,i in ins.items():
        if i.mnemonic.startswith("j") and i.operands[0].type==X86_OP_IMM:
            pred[i.operands[0].imm].append(a)
        if i.mnemonic not in ("jmp","ret","ud2","int3"):
            pred[a+i.size].append(a)
    todo = deque([(start,())])
    seen = set()
    while todo:
        a,path = todo.popleft()
        if a in seen or len(path)>192:
            continue
        seen.add(a)
        for p in pred[a]:
            i = ins[p]
            seq = (p,)+path
            writes = {i.reg_name(r) for r in i.regs_access()[1]}
            if i.mnemonic != "call" and writes.intersection({"rsp","esp","sp","spl"}):
                continue
            if not writes.intersection({reg,reg+"d",reg+"w",reg+"b"}):
                todo.append((p,seq))
                continue
            if i.mnemonic not in ("lea","mov") or i.reg_name(i.operands[0].reg)!=reg:
                continue
            src = i.operands[1]
            if src.type!=X86_OP_MEM or src.mem.index or src.mem.segment:
                continue
            if i.mnemonic=="lea" and src.mem.base==X86_REG_RSP:
                return SP+i.disp,seq
            if i.mnemonic=="mov" and src.mem.base==X86_REG_RIP:
                return i.address+i.size+i.disp,seq
    raise AssertionError((hex(start),reg))


def trace(code,j,word,shift=0):
    first, = [k-1 for k in range(j-14,j) if code[k].mnemonic=="mov"
              and code[k].op_str.endswith(" + 0x38]")]
    start = code[first]
    if start.op_str=="rdx, qword ptr [rax]":
        first-=1
        start=code[first]
    prefix = ()
    regs = {"rsp":SP}
    base = start.reg_name(start.operands[1].mem.base)
    if base in ("r12","r15"):
        g,prefix = live_in(code,start.address,base)
        regs[base] = word(g)
    mem = {}
    def addr(i,operand):
        m = operand.mem
        assert not m.index and not m.segment
        if m.base==X86_REG_RIP:
            return i.address+i.size+m.disp
        v = regs.get(i.reg_name(m.base))
        return v+m.disp if v is not None else None

    for k in range(first,j+42):
        i = code[k]
        if i.mnemonic=="call":
            if k!=j:
                assert i.op_str=="0x5d004c0"
                break
            regs = {r:v for r,v in regs.items() if r in ("rsp","rbx","r12","r14","r15")}
            regs["rax"] = STREAM+shift
            continue
        if i.mnemonic=="test":
            assert i.op_str=="rax, rax" and regs["rax"]==1
            continue
        if i.mnemonic=="je":
            assert code[k-1].mnemonic=="test"
            continue
        dst,src = i.operands
        if i.mnemonic=="add":
            assert src.type==X86_OP_IMM and dst.size==8
            regs[i.reg_name(dst.reg)]+=src.imm
            continue
        assert i.mnemonic in ("mov","movups","lea") and dst.size in (8,16)
        if src.type==X86_OP_IMM:
            v = src.imm
        elif src.type==X86_OP_REG:
            name = i.reg_name(src.reg)
            if name=="r12" and name not in regs:
                assert not prefix and dst.type==X86_OP_MEM
                regs[name],prefix = live_in(code,start.address,name)
            v = regs.get(name)
        elif i.mnemonic=="lea":
            v = addr(i,src)
        else:
            a = addr(i,src)
            if a is None or a<0:
                v = mem.get(a)
            else:
                v = (word(a),word(a+8)) if src.size==16 else word(a)
        if dst.type==X86_OP_REG:
            assert i.reg_name(dst.reg)!="rsp"
            regs[i.reg_name(dst.reg)] = v
        else:
            assert dst.mem.base==X86_REG_RSP
            a = addr(i,dst)
            assert a%8==0
            for idx,val in enumerate(v if dst.size==16 else (v,)):
                mem[a+8*idx]=val
    else:
        raise AssertionError("no dispatch")
    e = regs["rdi"]
    assert mem[e]==1
    vs,m = mem[e+16],mem[e+24]
    site = word(m+64)
    assert word(site)==m and word(m+56)==1
    assert mem[vs+8]==1 and mem[vs+16]==m+48
    ent = mem[vs]
    key,msg,vt = (mem[ent+x] for x in (0,8,16))
    assert [mem[key+x] for x in range(0,40,8)]==[word(m+48),1,site,word(m+72),0]
    assert [word(vt+x) for x in range(0,32,8)]==[0,16,8,0x5d00090]
    lit,arg = mem[msg],mem[msg+8]
    field = mem[arg]-STREAM
    assert field==(0x124 if site==0x64f1588 else 0x114)
    return (code[first:k+1],prefix,site,m,vt,lit,field,mem[arg+8],
            [x-SP for x in (e,vs,ent,key,msg,arg)],mem.get(arg+24))
