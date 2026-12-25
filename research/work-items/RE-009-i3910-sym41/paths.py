"""Check the two local contexts separately, without the four transfer operands."""
from collections import defaultdict
from outside import BINARY, HEX, FIELDS, cs, operands, check, iter_unpack, sha


def graph(s,p,raw):
    rows={i.address-p:i for i in s.md.disasm(raw,p)}
    check(sum(i.size for i in rows.values())==len(raw),'instruction coverage')
    refs=operands(s.md,raw,p)
    shift=0 if p==BINARY else 2
    tables={}
    for k,slot,n in [(149-shift,138-shift,225),(215-shift,204-shift,18)]:
        base=refs[slot]
        words=s.get('.rodata',base,4*n)
        tables[k]=[base+d-p for (d,) in iter_unpack('<i',words)]
        check(rows[k].op_str in ('r9','r10'),'indexed jump')
    back=defaultdict(set)
    for k,i in rows.items():
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type==cs.CS_OP_IMM:
                target=i.operands[0].imm-p
                if 0<=target<len(raw):
                    back[target].add(k)
            else:
                for t in tables[k]:
                    back[t].add(k)
        if i.mnemonic not in ('jmp','ret','ud2','int3') and k+i.size<len(raw):
            back[k+i.size].add(k)
    check(set(back).issubset(rows),'interior destination')
    def ancestors(start):
        todo=[start]
        seen=set()
        while todo:
            k=todo.pop()
            if k not in seen:
                seen.add(k)
                todo.extend(back[k])
        check(0 in seen,'reachability')
        return seen
    return rows,tables,back,ancestors


def verify_paths(s,p,raw):
    rows,tables,back,ancestors=graph(s,p,raw)
    n,m=FIELDS[p]
    shift=0 if p==BINARY else 2
    guard=1126-shift
    dest=m-28
    def line(k):
        i=rows[k]
        return [k,i.mnemonic,i.op_str]
    def lines(a,b):
        return [line(k) for k in rows if a<=k<b]
    def sig(k,ins,ops):
        check(line(k)[1:]==[ins,ops],'bad '+str(k)+' '+ins+' '+ops)
    for k in (n,m):
        check(rows[k-1].mnemonic=='call' and raw[k:k+4]==bytes(4),'held-out call')
    sig(guard,'test','dl, dl')
    sig(guard+2,'je',hex(p+dest))
    chain=ancestors(guard)
    copied=ancestors(m-1)
    tail=[guard+2,dest,dest+5,dest+10,dest+19,dest+24,m-1]
    check(copied-chain==set(tail) and chain<=copied,'unique ingress to copied-buffer call')
    for k,prev in zip(tail,[guard]+tail):
        check(back[k]=={prev},'unguarded entry')
    for k in chain:
        i=rows[k]
        writes={i.reg_name(reg)for reg in i.regs_access()[1]}
        check(not i.group(cs.CS_GRP_CALL) and not writes&{'rdx','edx','dx','dl'},'changes DL')
    intended={0xc4,0xc5,0xc6}
    arms=tables[149-shift]
    check({x for x,k in enumerate(arms)if k in chain}==intended,'binary markers')
    check(all(k not in chain for k in tables[215-shift]),'second switch ingress')
    for delta,op,args in [
            (17,'sub','r8, rcx'),(12,'lea','r9, [rax + rcx]'),
            (8,'mov','qword ptr [rsi + 0x10], r9'),(4,'mov','qword ptr [rsi + 0x18], r8')]:
        sig(guard-delta,op,args)
    sig(guard+14,'mov','rdx, rcx')
    check(rows[guard+17].mnemonic=='call','alternate visit_bytes')
    window=0x10 if p==BINARY else 0x38
    sig(dest+19,'lea',f'rsi, [rsp + {window:#x}]')
    sig(m+4,'mov','rax, rbx')
    sig(m+7,'jmp',rows[521-shift].op_str)
    sig(408-shift,'movzx','eax, word ptr [rsi + 0x22]')
    sig(412-shift,'test','ax, ax')
    sig(421-shift,'dec','ax')
    sig(424-shift,'mov','word ptr [rsi + 0x22], ax')
    sig(440-shift,'lea',f'rdi, [rsp + {window:#x}]')
    sig(445-shift,'lea',f'rsi, [rsp + {0xa0 if p==BINARY else 0xa8:#x}]')
    sig(458-shift,'mov',f'eax, dword ptr [rsp + {window:#x}]')
    sig(482-shift,'cmp','eax, 1')
    check(rows[485-shift].mnemonic=='jne','array error')
    sig(501-shift,'movups','xmmword ptr [r14 + 0x18], xmm1')
    sig(506-shift,'movups','xmmword ptr [r14 + 8], xmm0')
    sig(511-shift,'mov','qword ptr [r14], 1')
    sig(518-shift,'mov','rax, r14')
    sig(521-shift,'jmp',hex(p+(1438 if p==BINARY else 1449)))
    arr=ancestors(n-1)
    check({x for x,k in enumerate(arms)if k in arr}=={0x90,0xdc,0xdd},'array markers')
    for k in (415,428):
        j=rows[k-shift]
        check(j.mnemonic=='je' and j.operands[0].imm-p not in arr,'depth failure')
    for k in (421,424,428,434,437,440,445,453):
        check(len(back[k-shift])==1,'depth bypass')
    return dict(array=lines(404-shift,526-shift),copied=lines(dest,m+12),
                payload=lines(guard-19,guard+27),copied_ancestors=sorted(chain),
                table_labels={str(k):v for k,v in tables.items()},
                copied_excluded_for_nonzero_DL=True)
