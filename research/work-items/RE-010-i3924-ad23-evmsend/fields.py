"""RE-010 #3924. Byte provenance for the straight-line copies in arm 75.

No register values or target functions are run. A path is an explicit list
of CFG edges. Names denote disjoint bytes or abstract addresses. At calls
the only results are the declared helper-boundary identities below.
"""
from functools import cache

import capstone as cs
from capstone import x86_const as x86


def require(ok, why):
    if not ok:
        raise ValueError(why)


def names(label, count, start=0):
    return tuple((label, n) for n in range(start, start + count))


def integer(value, n=8):
    return tuple((value >> (8*i)) & 255 for i in range(n))


def pointer(region, offset=0):
    return names((region, offset), 8)


def address(labels):
    require(len(labels) == 8 and isinstance(labels[0],tuple) and isinstance(labels[0][0],tuple),
            f'not an abstract pointer {labels!r}')
    pair=labels[0][0]
    require(labels == pointer(*pair), 'torn pointer')
    return pair


def register(i,reg):
    # Aliases used in this bounded window. There are no AH-style high-byte reads.
    s=i.reg_name(reg)
    if s.startswith('xmm'):
        return s
    if s[1:2].isdigit():
        return s.rstrip('bwd')
    if s in ('al','bl','cl','dl'):
        return 'r'+s[0]+'x'
    s=s.removesuffix('l')
    return 'r'+s[-2:]


def choose(ops,base,calls,branches,failed,special):
    # Pick fallthrough/taken from the observed guard order. Other edges choose
    # the path with all four string copies, assuming successful allocations.
    take={'token_length','spot_disabled','recipient_length','gas_limit','data_length','prepared'}
    if special is None:
        take.add('has_special')
    elif not special:
        take.add('same_token')
    if failed:
        take.symmetric_difference_update([failed])
    @cache
    def path(pc):
        i=ops[pc]
        if calls.get(pc) in ('fmt_panic','alloc_error','cleanup_panic','resume') or i.mnemonic=='ud2':
            return None
        if calls.get(pc)=='release_bytes' or i.mnemonic=='ret':
            return (0,(pc,))
        if i.mnemonic=='jmp':
            options=[i.operands[0].imm]
        elif pc in branches:
            options=[i.operands[0].imm if branches[pc] in take else pc+i.size]
        elif i.mnemonic.startswith('j'):
            options=[pc+i.size,i.operands[0].imm]
        else:
            options=[pc+i.size]
        paths=[item for nxt in options if (item:=path(nxt)) is not None]
        if not paths:
            return None
        score,rest=max(paths,key=lambda pair:pair[0])
        return score+int(calls.get(pc)=='malloc'),(pc,)+rest
    return path(base)[1]


def prove(ops,base,calls,refs,conditions,failed='',special=False,outline=False):
    branches={base+v['at']:k for k,v in conditions.get('branches',{}).items()}
    labels={base+v:k for k,v in conditions.get('tests',{}).items()}
    pcs=choose(ops,base,calls,branches,failed,special)
    refs={base+r['at']:r['role'] for r in refs}
    mem={}
    regs={'rsp':pointer('stack'),'rdi':pointer('output'),'rsi':pointer('state'),
          'rdx':pointer('user'),'rcx':pointer('input')}
    if outline:
        regs['rsi']=pointer('input')
    log=[]
    def reg(k,n=8):
        return regs.get(k,(None,)*16)[:n]
    def putreg(k,value):
        if len(value)==4 and not k.startswith('xmm'):
            value=value+integer(0,4)
        regs[k]=value+reg(k,16)[len(value):]
    def plus(p,off):
        region,k=address(p)
        return pointer(region,k+off)
    def store(p,data):
        region,k=address(p)
        for j,b in enumerate(data):
            mem[region,k+j]=b
    def load(p,n=8):
        region,k=address(p)
        return tuple(mem.get((region,k+j)) for j in range(n))
    def read(i,x,lea=False):
        if x.type==cs.CS_OP_REG:
            return reg(register(i,x.reg),x.size)
        if x.type==cs.CS_OP_IMM:
            return integer(x.imm,x.size)
        require(x.type==cs.CS_OP_MEM and x.mem.index==0,'unexpected addressing')
        if x.mem.base==x86.X86_REG_RIP:
            role=refs[i.address]
            return integer(0x22,1)*16 if role=='special' else pointer(role)
        place=plus(reg(register(i,x.mem.base)),x.mem.disp)
        return place if lea else load(place,x.size)
    def write(i,x,value):
        require(len(value)==x.size,'write width')
        if x.type==cs.CS_OP_REG:
            putreg(register(i,x.reg),value)
        else:
            store(read(i,x,True),value)
    def same(a,b,why):
        require(a==b,f'{why}: got {a!r}, expected {b!r}')
    def mark(role,pc):
        log.append([role,pc-base])
    def incoming(n,at=0):
        return names('input',n,at)
    def length(n):
        return incoming(8,n*24+16)
    def header(n):
        return length(n)+pointer('string',n)+length(n)
    def cloned():
        return sum((header(n) for n in range(4)),())+names('clone1',32)+incoming(54,128)
    def asset(p):
        # All six string headers and all six references must describe the same
        # synthesized record. No content is inferred from the strings' capacity.
        expect=(names('rendered',24),header(2),integer(4)+pointer('spot')+integer(4),
                header(0),header(1),integer(0)+integer(1)+integer(0))
        for n,h in enumerate(expect):
            same(load(plus(p,n*24),24),h,'asset header '+str(n))
        same(load(plus(p,144),40),incoming(40,128)[:32]+incoming(8,168),'chain and nonce')
        same(load(plus(p,184),1),incoming(1,181),'chain selector')
        same(load(pointer('spot'),4),tuple(b'spot'),'spot bytes')
    def clobber():
        for k in tuple(regs):
            if k in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11') or k.startswith('xmm'):
                del regs[k]
    store(pointer('input'),incoming(184))
    copied=0
    nclone=0
    for pc in pcs:
        i=ops[pc]
        op=i.mnemonic
        x=i.operands
        if op.startswith('mov'):
            val=read(i,x[1])
            if op=='movzx':
                val+=integer(0,x[0].size-len(val))
            write(i,x[0],val)
        elif op=='lea':
            write(i,x[0],read(i,x[1],True))
        elif op=='xor':
            require(x[0].reg==x[1].reg,'non-zeroing xor')
            write(i,x[0],integer(0,x[0].size))
        elif op=='bswap':
            write(i,x[0],read(i,x[0])[::-1])
        elif op=='call':
            role=calls[pc]
            a,b,c,d,e,f=[reg(s) for s in ('rdi','rsi','rdx','rcx','r8','r9')]
            table=reg('rax')
            clobber()
            if role=='copy':
                same(b,pointer('input'),'clone action')
                store(a,cloned())
                copied=4
                nclone=1
            elif role=='malloc':
                if copied<4:
                    same(a,length(copied),'clone allocation')
                    putreg('rax',pointer('string',copied))
                elif failed=='token_known':
                    same(a,length(0),'unknown allocation')
                    putreg('rax',pointer('error_token'))
                else:
                    same(a,integer(4),'spot allocation')
                    putreg('rax',pointer('spot'))
            elif role=='memcpy':
                if copied<4:
                    same((a,b,c),(pointer('string',copied),incoming(8,copied*24+8),length(copied)),
                         'clone source, destination and size')
                    copied+=1
                else:
                    same((a,b,c),(pointer('error_token'),pointer('string',0),length(0)),'unknown name')
                putreg('rax',a)
            elif role=='clone_bytes':
                if not nclone:
                    same((table,b,c,d),(incoming(8,96),pointer('input',120),incoming(8,104),incoming(8,112)),
                         'first bytes clone')
                else:
                    same((table,c,d),(names('clone1',8),names('clone1',8,8),names('clone1',8,16)),
                         'second bytes clone')
                    same(load(b),names('clone1',8,24),'second clone storage')
                nclone+=1
                store(a,names('clone'+str(nclone),32))
            elif role=='lookup':
                same((a,b,c),(pointer('string',0),length(0),pointer('state',144)),'token lookup arguments')
                putreg('rdx',names('index',8))
                putreg('rax',names('known',8))
            elif role=='write':
                same((b,c),(pointer('writer'),pointer('template')),'writer and format template')
                same(load(plus(d,8)),pointer('debug'),'debug formatter')
                expected=tuple([0x22]*20) if special else tuple([0x20]+[0]*11)+names('index',8)[::-1]
                same(load(load(d),20),expected,'formatted address')
                store(a,names('rendered',24))
            elif role=='parse':
                same((b,c,d[:1]),(pointer('string',3),length(3),incoming(1,180)),'recipient parser arguments')
                store(a,names('parsed',112))
            elif role=='prepare':
                same(b,pointer('state'),'preparation state')
                record=load(c)
                asset(record)
                for j in range(6):
                    same(load(plus(c,j*8)),plus(record,j*24),'six borrowed fields')
                exp=names('clone2',32)+names('parsed',32,2)+incoming(20,160)
                same(load(d,84),exp,'owned payload')
                store(a,names('prepared',192))
            elif role=='copy_record':
                same(c,integer(184),'transfer width')
                same(load(b,184),names('prepared',184,8),'transfer input')
                store(a,load(b,184))
                putreg('rax',a)
            elif role=='commit':
                same((a,b,c,e,f),(pointer('output'),pointer('state'),pointer('user'),integer(1),incoming(8,168)),
                     'execution arguments')
                same(load(d,184),names('prepared',184,8),'execution transfer')
                store(a,names('response',112))
            elif role=='asset_drop':
                asset(a)
            elif role=='release_bytes':
                same((table,load(a),b,c),(names('clone1',8),names('clone1',8,24),
                                         names('clone1',8,8),names('clone1',8,16)),'release first clone')
            else:
                raise ValueError(f'unexpected path call {role}')
            mark(role,pc)
        elif pc in labels and op=='test':
            same(read(i,x[0]),names('known',1),'token known bit')
        elif pc in labels and op=='cmp':
            if labels[pc] in ('spot_disabled','has_special','same_token'):
                same(reg(register(i,next(o for o in x if o.type==cs.CS_OP_MEM).mem.base)),
                     pointer('state'),'exchange base')
            expected={'token_length':length(0),'recipient_length':length(3),
                      'gas_limit':incoming(8,160),'numeric':incoming(8,160),
                      'data_length':names('clone1',8,16),'same_token':names('index',8),
                      'parsed':names('parsed',2)+integer(0,2),'prepared':names('prepared',4)}
            if labels[pc] in expected:
                same(read(i,x[0]),expected[labels[pc]],'guard source '+labels[pc])
            if labels[pc]=='numeric':
                same(read(i,x[1]),integer(0x0CCC_CCCC_CCCC_CCCC),'numeric cutoff')
            mark(labels[pc],pc)
        else:
            require(op.startswith('j') or op in ('push','pop','sub','add','ret','test','cmp','nop'),
                    f'unhandled copy instruction {op} at {pc:#x}')
    out=pointer('output')
    require(copied==4,'four successful input string copies')
    if outline:
        same(load(out,182),cloned(),'outlined action clone')
    elif not failed:
        same(load(out,112),names('response',112),'direct response')
    elif failed=='parsed':
        same(load(out,112),names('parsed',112),'parser error bytes')
    elif failed=='prepared':
        same(load(out,112),names('prepared',112,16),'preparation error bytes')
    else:
        tag={'token_length':0x158,'recipient_length':0x158,'spot_disabled':0x108,
             'token_known':0x107,'numeric':0x154,'gas_limit':0x15e,'data_length':0x157}[failed]
        same(load(out,2),integer(tag,2),'error discriminant')
        field=plus(out,8)
        if failed in ('token_length','recipient_length'):
            same(load(load(field),24),header(0 if failed=='token_length' else 3),'length header')
        if failed=='data_length':
            same(load(load(field),32),names('clone1',32),'long data header')
        if failed=='token_known':
            same(load(field,24),length(0)+pointer('error_token')+length(0),'owned unknown token')
        if failed=='numeric':
            same(load(field),incoming(8,160),'rejected gas')
    return log
