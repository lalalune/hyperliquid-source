"""Partition #115 FDEs by observed refs, relaxing only verified direct rel32 branches."""
from collections import defaultdict
import json
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from buckets import inv, read, SHA, T, A


def refine(graph):
    # Split a shape whenever one of its direct branch targets splits. Keep
    # external data, indirect slots and all address-taking instructions exact.
    rep={a:0 for a in graph}
    rounds=[]
    while True:
        families={}
        after={}
        for a,(shape,refs,direct) in graph.items():
            key=(shape,refs,tuple(rep[d] for d in direct))
            after[a]=families.setdefault(key,a)
        rounds.append(len(families))
        if after==rep:
            return after,rounds
        if not (len(rounds)==1 or rounds[-1]>rounds[-2]):
            raise AssertionError()
        rep=after


def check():
    # Identical recursive pairs at distinct VAs, then a change at a leaf.
    g={1:(1,(),(2,)),2:(2,(),(1,)),3:(1,(),(4,)),4:(2,(),(3,))}
    if not (refine(g)[0]=={1:1,2:2,3:1,4:2}):
        raise AssertionError()
    g[2]=(2,((7,'lea',32),),(1,))
    g[4]=(2,((7,'lea',64),),(3,))
    if not (len(set(refine(g)[0].values()))==4):
        raise AssertionError()
    g[4]=(2,((7,'mem',32),),(3,))
    if not (len(set(refine(g)[0].values()))==4):
        raise AssertionError()


def audit(img,ends,shape,strict,groups,rows):
    check()
    graph={}
    with inv.CACHE.open() as f:
        if not (json.loads(next(f))==[SHA,'5.0.7']):
            raise AssertionError()
        for line,(a,b) in zip(f,ends.items(),strict=True):
            start,end,_,refs=json.loads(line)
            if not ((a,b)==(start,end)):
                raise AssertionError()
            fixed=[]
            direct=[]
            for off,kind,d in refs:
                if kind in ('call','jump') and d in ends and off+5<=b-a:
                    ins=read(img,a+off,5)
                    op=0xe8 if kind=='call' else 0xe9
                    if ins[0]==op and a+off+5+int.from_bytes(ins[1:],'little',signed=True)==d:
                        direct.append(d)
                        d=-1
                fixed.append((off,kind,d))
            graph[a]=(shape[a],tuple(fixed),tuple(direct))
    rep,rounds=refine(graph)
    if not (rep[A]!=rep[T] and rep[0x14c2880]!=rep[0x57d15b0]):
        raise AssertionError()
    # A different VA alone is not a conflict in the pointed-to contents.
    for table in (0x63fa528,0x64b1120):
        for i,name in enumerate((b'Local',b'Sandbox',b'Testnet',b'Mainnet')):
            n=int.from_bytes(read(img,0x458700+8*i,8),'little')
            if not (read(img,img.relative[table+8*i],n)==name):
                raise AssertionError()
    resolved=defaultdict(set)
    trace={}
    for digest,group in groups.items():
        active=group&rows.keys()
        if not active or len({strict[a] for a in group})<2:
            continue
        if len({rep[a] for a in group})!=1:
            continue
        for a in active:
            resolved[rows[a][0]].add(a)
        # Include the transitive destination pairs proving this partition.
        todo=[(min(group),a) for a in sorted(group) if a!=min(group)]
        while todo:
            a,b=todo.pop()
            if (a,b) in trace or a==b:
                continue
            if not (graph[a][:2]==graph[b][:2] and rep[a]==rep[b]):
                raise AssertionError()
            pairs=list(zip(graph[a][2],graph[b][2],strict=True))
            trace[a,b]=[(x,y) for x,y in pairs if x!=y]
            todo.extend(trace[a,b])
    decoder=Cs(CS_ARCH_X86,CS_MODE_64)
    decoder.detail=True
    def verify_bytes(a,b):
        # Prove the only differing bytes are displacements of recorded refs.
        x=read(img,a,ends[a]-a)
        y=read(img,b,ends[b]-b)
        if not (len(x)==len(y)):
            raise AssertionError()
        allowable=set()
        left=decoder.disasm(x,a)
        right=decoder.disasm(y,b)
        for i,j in zip(left,right,strict=True):
            off=i.address-a
            if not (off==j.address-b and i.size==j.size and i.mnemonic==j.mnemonic):
                raise AssertionError()
            if i.bytes==j.bytes:
                continue
            if i.bytes[0] in (0xe8,0xe9) and i.size==5:
                d,e=i.operands[0].imm,j.operands[0].imm
                if not (d==e or (d in graph and e in graph and rep[d]==rep[e])):
                    raise AssertionError()
                field=1
            elif i.disp_size==4 and 'rip' in i.op_str and 'rip' in j.op_str:
                if not (i.address+i.size+i.disp==j.address+j.size+j.disp):
                    raise AssertionError()
                field=i.disp_offset
            else:
                if not (i.mnemonic.startswith('j') and i.imm_size==4):
                    raise AssertionError()
                if not (i.operands[0].imm==j.operands[0].imm):
                    raise AssertionError()
                field=i.imm_offset
            allowable.update(range(off+field,off+field+4))
        if not (all(i in allowable or v==y[i] for i,v in enumerate(x))):
            raise AssertionError()
    result=[['left','right','shape','strict_left','strict_right','distinct_direct_targets']]
    for (a,b),pairs in sorted(trace.items()):
        verify_bytes(a,b)
        result.append([hex(a),hex(b),hex(shape[a]),hex(strict[a]),hex(strict[b]),
                       ','.join(f'{x:x}/{y:x}' for x,y in pairs) or '-'])
    print('partitions',rounds,'pairs',len(trace))
    return resolved,rounds,result
