"""Conservative exterior reference survey while both readers are absent."""
from bisect import bisect_right
from collections import defaultdict

import numpy as np
from outside import cs, check, pack


def signed_words(s,targets):
    # Every byte alignment. Includes direct rel32 transfers and all RIP forms
    # ending with disp32 or with up to four trailing immediate bytes.
    code=s.parts['.text']
    start=s.base['.text']
    out=[]
    for j in range(0,len(code)-3,1<<20):
        n=min(len(code)-3-j,1<<20)
        arr=np.ndarray(shape=(n,),buffer=code,offset=j,dtype='<i4',strides=(1,))
        places=start+j+4+np.arange(n,dtype=np.int32)+arr
        # Sorted goals narrowly bound the candidate range, reducing cross products.
        for q in targets:
            for x in np.flatnonzero((places>=q-4)&(places<=q)):
                location=start+j+int(x)
                trailing=q-int(places[x])
                pos=bisect_right(s.ordered,location)-1
                parent=s.ordered[pos] if pos>=0 else None
                k=location-parent if parent else None
                ok=bool(parent and 0<=k<=s.sizes[parent]-4 and s.refs(parent).get(k)==q)
                out.append([q,location,trailing,parent,k,ok])
    return sorted(out)


def disasm(s,p):
    raw=s.body(p)
    rows=list(s.md.disasm(raw,p))
    check(sum(i.size for i in rows)==len(raw),'truncated '+hex(p))
    return rows


def reg64(i,op):
    name=i.reg_name(op)
    if name.startswith('e'):
        return 'r'+name[1:]
    if name.endswith('d') and name[1:-1].isdigit():
        return name[:-1]
    return name


def switch(s,rows,j):
    jump=rows[j]
    load_i=next(k for k in range(j-2,j-6,-1) if rows[k].mnemonic=='movsxd')
    start,read,add=rows[load_i-1:load_i+2]
    dst=jump.operands[0].reg
    base=start.operands[0].reg
    m=read.operands[1].mem
    check(jump.mnemonic=='jmp' and start.mnemonic=='lea' and
          start.operands[1].mem.base==cs.x86.X86_REG_RIP and
          m.base==base and m.scale==4 and m.disp==0 and
          read.operands[0].reg==dst and add.mnemonic=='add' and
          [o.reg for o in add.operands]==[dst,base],'table skeleton')
    for op in rows[load_i+2:j]:
        check(op.mnemonic in ('mov','lea') and dst not in op.regs_access()[1],'jump register preserved')
    a=load_i-2
    ix=reg64(read,m.index)
    if rows[a].mnemonic=='movzx':
        check(rows[a].operands[1].size==1 and rows[a].operands[0].size==4,'byte index')
        bound=255
    else:
        a=next(k for k in range(load_i-2,load_i-11,-1)if rows[k].mnemonic=='cmp')
        bound=rows[a].operands[1].imm
        guard=rows[a+1:load_i-1]
        check(sum(g.mnemonic=='ja'for g in guard)==1 and 0<=bound<=255 and
              rows[a].operands[1].type==cs.CS_OP_IMM and rows[a].operands[0].size in (4,8),'index range')
        for op in guard:
            check(op.mnemonic in ('mov','lea','ja') and
                  all(reg64(op,r)!=ix for r in op.regs_access()[1]),'index preserved')
    check(reg64(rows[a],rows[a].operands[0].reg)==ix,'guard index')
    table=start.address+start.size+start.operands[1].mem.disp
    words=np.frombuffer(s.get('.rodata',table,(bound+1)*4),dtype='<i4')
    return [rows[a].address,jump.address,table,bound],{table+int(k)for k in words}


def call_proof(rows,p,pc):
    index=next(k for k,i in enumerate(rows)if i.address==pc)
    op=rows[index]
    check(op.mnemonic=='call' and op.size==5,'direct call')
    if rows[index-1].op_str=='edx, 1':
        first=rows[index-1]
        branch=None
    else:
        branches=[(a,b)for a,b in zip(rows,rows[1:]) if b.mnemonic=='je'
                  and pc in (b.address+b.size,b.operands[0].imm) and a.op_str=='edx, 1']
        check(len(branches)==1,'direct or split setup')
        first,branch=branches[0]
    check(first.bytes==bytes.fromhex('ba01000000'),'EDX is one')
    block=[first.address+5,pc]
    return dict(owner=p,pc=pc,setter=first.address,
                fork=branch.address if branch else None,protected=sorted(set(block)))


def census(s,pairs):
    children={q for pair in pairs.values()for q in pair}
    targets=sorted(set(pairs)|children)
    matches=signed_words(s,targets)
    check(not any(m[-1] and m[0] in children for m in matches),'exterior use of child')
    extents={p:len(s.c[p]['raw']) if p in pairs else s.sizes[p]for p in targets}
    rel=[(k,v)for k,v in s.dyn.items()if any(p<=v<p+n for p,n in extents.items())]
    words=[[q,key,buf.find(pack('<Q',q))]for q in targets
           for key,buf in s.parts.items() if pack('<Q',q)in buf]
    check(not rel and not words,'address observed')
    cases=defaultdict(list)
    for q,at,extra,p,k,yes in matches:
        if yes:
            check(not extra,'direct call uses last four bytes')
            cases[p].append((q,at-1))
    calls=[]
    switches={}
    protected={}
    for p,pending in sorted(cases.items()):
        rows=disasm(s,p)
        direct=set()
        indirect=set()
        guards=[]
        for j,i in enumerate(rows):
            if i.group(cs.CS_GRP_JUMP)or i.group(cs.CS_GRP_CALL):
                if i.operands[0].type==cs.CS_OP_IMM:
                    direct.add((i.address,i.operands[0].imm))
                elif i.group(cs.CS_GRP_JUMP):
                    bounds,points=switch(s,rows,j)
                    guards.append(bounds)
                    indirect.update(points)
        checks=set()
        allowed=set()
        for q,pc in pending:
            r=call_proof(rows,p,pc)
            check((pc,q)in direct,'callee')
            if r['fork'] is not None and pc!=r['fork']+6:
                allowed.add((r['fork'],pc))
            checks.update(r['protected'])
            calls.append(dict(target=q,**r))
        # No direct or candidate jump table entrance into the middle of an
        # index/limit sequence or at a call after bypassing the flag setter.
        for a,b,_,_ in guards:
            checks.update(i.address for i in rows if a<i.address<=b)
        check({edge for edge in direct if edge[1] in checks}==allowed,'direct bypass '+hex(p))
        check(not indirect&checks,'table bypass '+hex(p))
        check(not set(s.dyn.values())&checks,'addressable setup')
        protected[hex(p)]=sorted(q-p for q in checks)
        switches[hex(p)]=guards
    check(len(calls)==31 and len(cases)==15 and sum(r['fork']is not None for r in calls)==2,
          'complete direct census')
    return dict(signed_words=matches,calls=calls,guards=switches,protected_offsets=protected,
                absolute_words=words,relative=rel)
