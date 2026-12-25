"""Reconstruct the DWARF programs and Itanium call site table from stack and control flow."""
from struct import pack
from redact import check,one,i32,FOUR,LIST,FMT,FMT2,DROP,ROOTS

DWARF = {'rbx':3,'r12':12,'r13':13,'r14':14,'r15':15,'rbp':6}


def uleb(n):
    check(n >= 0, "negative ULEB")
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + uleb(n >> 7)


def program(s,p):
    code=s.c[p]['raw']
    ops=list(s.md.disasm(code,0))
    check(sum(i.size for i in ops)==len(code),"unplaced disassembly")
    tail=bytearray(b'\x04'+bytes(4) if p==DROP else b'\0')
    rows=[]
    saved={}
    here=0
    height=peak=8
    for j,i in enumerate(ops):
        after=i.address+i.size
        restore=False
        if i.mnemonic=='push':
            height+=8
            if i.op_str!='rax':
                saved[i.op_str]=height//8
        elif i.mnemonic=='pop':
            height-=8
        elif i.mnemonic in ('sub','add') and i.op_str.startswith('rsp, '):
            height+=(1 if i.mnemonic=='sub' else -1)*i.operands[1].imm
        elif i.mnemonic in ('jmp','ret') and after<len(code) and height==8:
            if p in (FMT,FMT2):
                check(after==44 and set(saved)=={'rbx'},"shrink wrapping")
                restore=True
            else:
                check(p in (FOUR,DROP),"unmodeled return")
                height=peak
        else:
            continue
        peak=max(peak,height)
        distance=after-here
        tail.extend([64+distance] if distance<64 else [2,distance])
        if restore:
            tail.append(192+DWARF['rbx'])
        else:
            tail.append(14)
            tail.extend(uleb(height))
        rows.append([after,height])
        here=after
        if i.mnemonic in ('push','sub') and not (ops[j+1].mnemonic=='push' or
                  (ops[j+1].mnemonic=='sub' and ops[j+1].op_str.startswith('rsp,'))):
            for reg,num in DWARF.items():
                if reg in saved:
                    tail.append(128+num)
                    tail.extend(uleb(saved[reg]))
    tail+=bytes((-len(tail))%4)
    return rows,saved,bytes(tail)


def except_bytes(s):
    ops=list(s.md.disasm(s.c[DROP]['raw'],0))
    calls=[i for i in ops if i.mnemonic=='call']
    first,free,resume,second,cleanup=calls
    check(first.op_str==second.op_str=='rbp' and resume.mnemonic=='call' and
          cleanup.address+cleanup.size==len(s.c[DROP]['raw']),"unwind guard calls")
    landing=one([i.address+i.size for i in ops if i.mnemonic=='ret'],"landing pad")
    a=first.address+first.size
    sites=[[first.address,first.size,landing,0],[a,second.address-a,0,0],
           [ops[ops.index(second)-1].address,0,cleanup.address,1]]
    sites[1][1]=sites[2][0]-a
    sites[2][1]=second.address+second.size-sites[2][0]
    check(landing<free.address<resume.address<sites[2][0] and
          ops[ops.index(second)-1].op_str=='rdi, r12',"cleanup order")
    table=b''.join(uleb(x) for row in sites for x in row)
    body=bytes([1])+uleb(len(table))+table+bytes([127,0])
    body+=bytes((-(3+len(body)))%4)
    # -1 filter and a zero-terminated empty exception specification at type base.
    value=bytes([255,155])+uleb(len(body))+body+bytes(1)
    check(len(value)==25,"exception size")
    return sites,value


def solve(s):
    frames={}
    sites,lsda=except_bytes(s)
    lo,hi=s.limits
    # Independent predecessor table. Rust LLVM uses an empty exception
    # specification on this path too. Follow its type and action encodings.
    import unwind_compare_115 as u
    before=s.get('.gcc_except_table',lo,hi-28-lo)
    left=u.parse_lsda(before,0,len(before),None)
    begin=(lo+len(left['raw'])+3)&~3
    check(begin==hi-28 and hi==((begin+len(lsda)+3)&~3),"exception gap")
    for p in sorted(ROOTS):
        prior,after,a,b=one((g for g in s.gaps if g[0]<p<g[1]),"frame gap")
        def parent(q):
            pos=s.starts[q]+4
            return pos-i32(s.get('.eh_frame',pos,4))
        cie=one([parent(q) for q in [prior,after]+s.peers(p)],"CIE identity")
        n=len(s.c[p]['raw'])
        steps,saved,tail=program(s,p)
        size=16+len(tail)
        def width(q):
            return 16+len(program(s,q)[2])
        check(sum(width(q)for q in ROOTS if prior<q<after)==b-a,"FDE gap")
        place=a+sum(width(q)for q in ROOTS if prior<q<p)
        # Every external peer corroborates the computed program. None supplies the bytes.
        for q in s.peers(p):
            f=s.starts[q]
            check(s.frames[f][1]==size,"external FDE size")
            actual=s.get('.eh_frame',f+16,size-16)
            if p==DROP:
                check(s.get('.gcc_except_table',s.lsda(q),len(lsda))==lsda,"external LSDA")
                actual=actual[:1]+bytes(4)+actual[5:]
            check(actual==tail,"external CFI "+hex(p))
        base=s.base['.eh_frame_hdr']
        h=s.rows[p]
        for side in (-8,8):
            while h+side in s.rows.values():
                side+=8 if side>0 else -8
            adj=base+i32(s.get('.eh_frame_hdr',h+side,4))
            check(adj==s.near(p)[int(side>0)],"index gap")
        row=pack('<ii',p-base,place-base)
        values={'index':(h,row)}
        if p==DROP:
            values['lsda']=(begin,lsda)
            tail=tail[:1]+pack('<i',begin-place-17)+tail[5:]
        values['fde']=(place,pack('<IIiI',size-4,place+4-cie,p-place-8,n)+tail)
        frames[p]=dict(cie=cie,adjacent=[prior,after],steps=steps,saved=saved,
                       sites=sites if p==DROP else [],
                       windows={k:dict(address=x,hex=data.hex()) for k,(x,data) in values.items()})
    return frames
