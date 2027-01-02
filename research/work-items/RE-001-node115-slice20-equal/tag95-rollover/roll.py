"""RE-010 #3914. Compare native iterator dispatch and its live register flow."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'tag95-initial-cursors'))
from check import images,decode,md

def edges(i):
    fall = i.address+i.size
    if i.mnemonic in ('ret','ud2'):
        return []
    if i.mnemonic.startswith('j'):
        if not (i.operands[0].type==2):
            raise AssertionError()
        return [i.operands[0].imm]+([] if i.mnemonic=='jmp' else [fall])
    return [fall]


def wide(name):
    if name=="bp":
        return "rbp"
    if name in ('al','cl','cx'):
        return 'r'+name[0]+'x'
    if name.startswith('e') and name!='eflags':
        return 'r'+name[1:]
    if name.startswith('r') and name[-1] in 'dw':
        return name[:-1]
    return name


def live(body,panic,memcmp):
    flow = {}
    for pc,i in body.items():
        if pc>=panic:
            continue
        reads,writes = [{wide(i.reg_name(r)) for r in a} for a in i.regs_access()]
        if i.mnemonic=='nop':
            reads,writes=set(),set()
        if i.mnemonic=='xor' and i.operands[0].reg==i.operands[1].reg:
            reads=set()
        if i.mnemonic=='call':
            if not (pc==memcmp):
                raise AssertionError()
            reads=set('rsp rdi rsi rdx'.split())
            writes=set('rax rcx rdx rsi rdi r8 r9 r10 r11 eflags xmm0 xmm1 xmm2 xmm3'.split())
        if i.mnemonic=='ret':
            reads.add('rax')
        flow[pc]=(reads,writes,edges(i))
    need = {pc:set() for pc in body}
    while True:
        changed=False
        for pc,(use,kill,succ) in reversed(flow.items()):
            new=use|(set().union(*(need[x] for x in succ))-kill)
            if new!=need[pc]:
                need[pc]=new
                changed=True
        if not changed:
            return need


def rename(order,x):
    if x<(0x32 if order else 0x2d):
        return {}
    if order:
        return {'r12':'r15','r15':'r12'}
    if 0x38e<=x<=0x3b6 and x not in (0x3a0,0x3a3,0x3a6):
        return {'rdx':'rdi','rsi':'rdx'}
    return {'rdi':'rdx','rdx':'r13' if x<0xe6 else 'rdi'}


def compare(a,b,order,x):
    if not (a.mnemonic==b.mnemonic):
        raise AssertionError()
    if a.mnemonic=="nop":
        if not (a.bytes==b.bytes):
            raise AssertionError()
        return
    if a.mnemonic.startswith('j'):
        return
    for u,v in zip(a.operands,b.operands,strict=True):
        if not ((u.type,u.size)==(v.type,v.size)):
            raise AssertionError()
        if u.type==1:
            name=a.reg_name(u.reg)
            if not (rename(order,x).get(name,name)==b.reg_name(v.reg)):
                raise AssertionError()
        elif u.type==2:
            if not (u.imm==v.imm):
                raise AssertionError()
        else:
            if not (u.type==3):
                raise AssertionError()
            if not (all(not m.index and not m.segment for m in (u.mem,v.mem))):
                raise AssertionError()
            if not ((u.mem.base,u.mem.disp)==(v.mem.base,v.mem.disp)):
                raise AssertionError()


def run(sym,base,t,c):
    order=sym=='5order'
    if order:
        todo=[(0,0),(0x81,0x81),(0x2b4,0x2a4)]
        stops={0xc6:0xc6,0x306:0x2f6,0x595:0x541,0x5b0:0x55c,0x6d2:0x681,0x530:0x500}
        lt,lc=live(t,0x6b4,0x530),live(c,0x663,0x500)
    else:
        todo=[(0,0),(0x50,0x50),(0x372,0x2f2)]
        stops={0x93:0x93,0x109:0xf9,0x554:0x4fd,0x5af:0x55f,0x681:0x631,0x4e2:0x4b2}
        lt,lc=live(t,0x663,None),live(c,0x613,None)
    pairs=dict(stops)
    while todo:
        x,y=todo.pop()
        if x in pairs:
            if not (pairs[x]==y):
                raise AssertionError()
            continue
        if not (y not in pairs.values()):
            raise AssertionError()
        pairs[x]=y
        a,b=t[x],c[y]
        compare(a,b,order,x)
        todo.extend(zip(edges(a),edges(b),strict=True))
    count=raw=controls=0
    for x,y in sorted(pairs.items()):
        names={} if x in (0x2d,0x32) else rename(order,x)
        if not (len(lt[x])==len(lc[y]) and {names.get(n,n) for n in lt[x]}==lc[y]):
            raise AssertionError((hex(x),lt[x],lc[y]))
        if x in stops:
            continue
        a,b=t[x],c[y]
        for z in edges(a):
            after=rename(order,z)
            for n in lt[z]:
                if not (names.get(n,n)==after.get(n,n) or (
                    x in (0x2d,0x32) and n==a.reg_name(a.operands[0].reg)
                )):
                    raise AssertionError((hex(x),hex(z),n))
        print(hex(base+x),a.bytes.hex(),a.mnemonic,a.op_str,hex(y),b.bytes.hex(),b.mnemonic,b.op_str,'live',','.join(sorted(lt[x])))
        count+=1
        raw+=a.bytes==b.bytes
        for i in (a,b):
            if i.mnemonic.startswith('j'):
                k=i.imm_offset
            elif i.disp_size:
                k=i.disp_offset
            elif i.imm_size:
                k=i.imm_offset
            elif i.modrm_offset:
                k=i.modrm_offset
            else:
                continue
            data=bytearray(i.bytes)
            data[k]^=1
            ops=list(md.disasm(bytes(data),i.address))
            if len(ops)==1 and ops[0].size==i.size:
                try:
                    if not (edges(ops[0])==edges(i)):
                        raise AssertionError()
                    compare(*((ops[0],b) if i is a else (a,ops[0])),order,x)
                except AssertionError:
                    pass
                else:
                    raise AssertionError(('miss',hex(x),i.op_str))
            controls+=1
    print(sym,count,raw,controls)

for sym,base,a,b in images(Path(sys.argv[1])):
    run(sym,base,decode(a),decode(b))
