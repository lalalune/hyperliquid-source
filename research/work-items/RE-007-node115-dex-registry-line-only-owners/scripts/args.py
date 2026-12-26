"""Approximate linear tracking: offsets read or written through each incoming argument (register copies and stack spills followed, no control flow)."""
from facts import *
from capstone.x86 import *
A6=['rdi','rsi','rdx','rcx','r8','r9']
def args(a):
    I=ins(a); reg_={r:r for r in A6}; st={}; use=collections.defaultdict(collections.Counter); passed=collections.Counter(); base=None
    n64=lambda r: md.reg_name(r)
    sub={}
    for i in I:
        ops=i.operands
        for o in ops:
            if o.type==X86_OP_MEM and o.mem.base:
                b=n64(o.mem.base)
                if b in reg_ and i.mnemonic!='lea': use[reg_[b]][o.mem.disp]+=1
        if i.mnemonic=='call':
            t=target(i) 
            for k in A6:
                if k in reg_: passed[(reg_[k],k,t or i.op_str)]+=1
            for r in A6+['rax','r10','r11']: reg_.pop(r,None)
            continue
        if len(ops)==2 and i.mnemonic=='mov' and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG and n64(ops[1].reg) in reg_:
            reg_[n64(ops[0].reg)]=reg_[n64(ops[1].reg)]; continue
        if len(ops)==2 and i.mnemonic=='mov' and ops[0].type==X86_OP_MEM and n64(ops[0].mem.base or 0)=='rsp' and ops[1].type==X86_OP_REG:
            s=n64(ops[1].reg)
            if s in reg_: st[ops[0].mem.disp]=reg_[s]
            else: st.pop(ops[0].mem.disp,None)
            continue
        if len(ops)==2 and i.mnemonic=='mov' and ops[1].type==X86_OP_MEM and n64(ops[1].mem.base or 0)=='rsp' and ops[1].mem.disp in st and ops[1].size==8:
            reg_[n64(ops[0].reg)]=st[ops[1].mem.disp]; continue
        _,w=i.regs_access()
        for r in w:
            reg_.pop(n64(r),None)
            q={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp'}.get(n64(r)) or (n64(r)[:-1] if n64(r) and n64(r).endswith('d') and n64(r)[0]=='r' else None)
            if q: reg_.pop(q,None)
    return use,passed
REP=[0x2382fa0,0x23ea310,0x2419810,0x262aa00,0x273f660,0x2830710,0x2947ff0,0x297bfa0,0x2b7ca30,0x2b7d0a0,0x2bddac0,0x2bde720,0x2bf1e90,0x2c007e0,0x2c2e230,0x2c2f020,0x2c425d0,0x2c43530,0x2c44c50,0x2c4d2f0,0x38e06a0,0x38e2e10,0x55788e0,0x58fc770,0x5a18b30]
if __name__=='__main__':
    for a in REP:
        u,p=args(a); print('##',hex(a),END[a]-a)
        for k in A6:
            if u[k]: print('  ',k,' '.join(f"{'-' if d<0 else ''}{abs(d):#x}" for d in sorted(u[k]))[:330])
        x=[(r,k,hex(t) if type(t)==int else t[-12:]) for r,k,t in p]
        print('   pass',' '.join(f'{r}->{k}@{t}' for r,k,t in x)[:500])
