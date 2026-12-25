"""Pinned target, legacy code/data graph, caller guards and writer counterexample."""
from collections import Counter
from struct import unpack
from pathlib import Path
import json
import sys
import capstone as cs
from sections import HERE, digest, encode, require, roots

PRIOR=Path('research/work-items/RE-009-i3910-zstd43')
sys.path.insert(0,str(PRIOR))
import trace43 as prev

TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MODEL='18e82c377f621b689c7d3b0e95633737064d4381c4857af2ff298f863346adb6'
MATRIX='c9e12815f236b70fe25e934e0e1d0995e68c786b3f2681097cb0e52b5cbc4abe'
WRITER={0x60e6340:'CompressAndVerifyBlock',0x60e5610:'CompressBlock',0x60e40e0:'CompressData'}
IMPORTS={0x63f0e00:'__memcpy_chk',0x63f0d70:'__stack_chk_fail',0x63f0b50:'free',
         0x63f0b30:'malloc',0x63f0a60:'memcpy',0x63f0a70:'memmove',0x63f0a90:'memset'}
# These five compiler-identical, relocation-free sections need no source
# placement inference to check their content. Attribute by the caller edge only.
TWINS={0x62b1d50,0x62bbda0,0x62c2820,0x62d2170,0x62daec0}
RANGES=[
    (0x60e4110,0x60e4142),(0x60e4170,0x60e418b),(0x60e41ef,0x60e424c),
    (0x620e63a,0x620e657),(0x620e6e0,0x620e6f7),
    (0x628c700,0x628c761),(0x628c7f8,0x628c839),
    (0x628d961,0x628d9ff),(0x628da00,0x628db2b),(0x628db30,0x628dc5c),
    (0x628dcb1,0x628dd43),(0x628de18,0x628de24),
    (0x62b14b0,0x62b14de),(0x62b35c0,0x62b35ea),(0x62bd1f0,0x62bd21a),
    (0x62c90c0,0x62c90f1),(0x62d1190,0x62d11a2),(0x62d1478,0x62d1490),(0x62d9ca0,0x62d9cb2),
    (0x62d9f98,0x62d9fb5),(0x62e2e30,0x62e2ee7),(0x62e2f10,0x62e2f37),
    (0x62e3264,0x62e32e8),(0x62e24d0,0x62e2532),
    (0x62e2610,0x62e2631),(0x62e21ae,0x62e21fd),
    (0x62b1c96,0x62b1cee),(0x62bbd37,0x62bbd5e),(0x62c3e97,0x62c3ec0),
    (0x62d0d3c,0x62d0d61),(0x62d982c,0x62d9852),
    (0x62e27a2,0x62e27cd),(0x62e27f0,0x62e2803),(0x62e2831,0x62e2871),
    (0x62e28c8,0x62e2968),(0x62de909,0x62de93d),(0x62df760,0x62df787)
]


def load_sources(e):
    raw=(PRIOR/'records.json').read_bytes()
    require(digest(raw)==MATRIX and prev.uw.SHA256==prev.TARGET==TARGET,'prior or target')
    old=json.loads(raw)
    replay=json.loads(encode(prev.inspect(e)))
    require(all(old[k]==v for k,v in replay.items()),'zstd43 ingress replay')
    fresh=(HERE/'sections.json').read_bytes()
    require(digest(fresh)==MODEL,'compiler sections')
    models=json.loads(fresh)
    # Placements are measured link facts, never predictions of new fields.
    loc={}
    for line in (HERE/'placements.tsv').read_text().splitlines():
        unit,name,s=line.split('\t')
        require((unit,name) not in loc,'duplicate coordinate')
        loc[unit,name]=int(s,16)
    require(set(loc)=={(u,n) for u,d in models.items() for n in d},'incomplete placements')
    labels={p:n for (u,n),p in loc.items() if not n.startswith('.')}
    require(len(labels)==sum(not n.startswith('.')for u,n in loc),'aliased code')
    saved=prev.ROOTS,prev.EXTERN
    try:
        prev.ROOTS={**prev.ROOTS,**WRITER,**{p:n for p,n in labels.items() if p not in TWINS}}
        prev.EXTERN=IMPORTS
        code,origin,fields,files=prev.sources(e)
        imports=prev.imports(e)
    finally:
        prev.ROOTS,prev.EXTERN=saved
    require(files==old['inputs'],'compiler files')
    for p in TWINS:
        name=labels[p]
        require('decodeStreamX4.isra.0' in name,'twin identity')
        f=e.fdes[p]
        code[p]=e.body(p,f['end']-p)
        fields[p]=[]
        origin[p]=dict(symbol=name,size=len(code[p]),packet='direct leaf',fde=f['fde'],
                       sha256=digest(code[p]))
    require(len({digest(code[p]) for p in TWINS})==1,'five-way raw twin')
    require(all(d['symbol']==labels[p] for p,d in origin.items() if p in labels),'source labels')
    return models,loc,code,origin,fields,labels,imports,old


def compare(e,models,loc,code,fields):
    stats=Counter()
    placements={}
    pointers={}
    versions={}
    for unit,bank in models.items():
        legacy=unit.startswith('zstd_v')
        reached=set()
        todo=roots()[unit]
        while todo:
            name=todo.pop()
            if name in reached:
                continue
            reached.add(name)
            p=loc[unit,name]
            row=bank[name]
            size=row['size']
            what=unit+' '+name
            if name.startswith('.data.rel.ro.'):
                # ET_DYN stores zero bytes and resolves the words by RELATIVE.
                off=e._offset('.data.rel.ro',p)
                raw=bytearray(e.data[off:off+size])
                require(raw==bytes(size),'pointer image '+what)
                table={}
                for o,t,n,z in row['fields']:
                    k=n.removeprefix('.text.')
                    require(t==1 and z==0 and o%8==0 and o+8<=size,'absolute RELA')
                    q=loc[unit,k]
                    require(e.slots[p+o]==hex(q),'dynamic slot '+k)
                    require(e.slots[p+o]!=hex(q+1),'shifted slot')
                    table[hex(p+o)]=[hex(q),k]
                    todo.append(k)
                    stats['pointer_words']+=1
                require(all((p+o in e.slots)==(hex(p+o) in table) for o in range(0,size,8)),
                        'pointer null slots')
                pointers[hex(p)]=table
                kind='relro'
            elif name.startswith('.'):
                raw=bytearray(prev.ro(e,p,size))
                kind='rodata'
                for o,t,n,z in row['fields']:
                    k=n.removeprefix('.text.')
                    q=loc[unit,k]
                    expected=q+z-p-o
                    require(t==2 and o+4<=size and prev.word(raw,o)==expected,'table '+what)
                    require(prev.word(raw,o)!=expected+1,'shifted table')
                    raw[o:o+4]=bytes(4)
                    stats['switch_words']+=1
                    todo.append(k)
            else:
                raw=bytearray(code[p])
                kind='code'
                require(e.fdes[p]['end']==p+size,'FDE '+what)
                require(row['fields']==[[o,t,n,z]for o,t,n,q,z in fields[p]],'source RELA '+what)
                for o,t,n,q,z in fields[p]:
                    k=n.removeprefix('.text.')
                    if k in bank:
                        require(loc[unit,k]==q,'graph destination '+what)
                        todo.append(k)
                    elif legacy:
                        require(IMPORTS.get(q)==n,'unaccounted legacy reference '+what+' '+n)
                    require(t in (2,4,9,42) and o+4<=size,'relocation kind')
                    value=q+z-(p+o)
                    require(prev.word(raw,o)==value,'displacement '+what)
                    bad=bytearray(raw[o:o+4]);bad[0]^=1
                    require(prev.word(bad)!=value,'altered field '+what)
                    raw[o:o+4]=bytes(4)
                    stats['fields_'+str(t)]+=1
            require(len(raw)==size and digest(raw)==row['sha256'],'prelink '+what)
            raw[0]^=1
            require(digest(raw)!=row['sha256'],'corrupt '+what)
            stats[kind+'_sections']+=1
            stats[kind+'_bytes']+=size
        require(reached==bank.keys(),'graph reach '+unit)
        versions[unit]=dict(bodies=sum(not n.startswith('.') for n in reached),
                            bytes=sum(bank[n]['size'] for n in reached if not n.startswith('.')),
                            data=sum(n.startswith('.') for n in reached))
    return dict(stats=dict(stats),units=versions,slots=pointers)


def disassemble(e,code,origin,fields,labels,old):
    # Keep full-function decoder alignment and require a compiler relocation
    # for each selected inter-function direct call or tail transfer.
    decode=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ins={}
    calls={}
    indirect={}
    owners=set(labels)|set(WRITER)|{prev.MULTI}
    for p in sorted(owners):
        data=code[p]
        last=p
        for pc,size,op,args in decode.disasm_lite(data,p):
            require(pc==last,'alignment')
            last+=size
            ins[pc]=(op+' '+args).strip()
            if op not in ('call','jmp'):
                continue
            if not args.startswith('0x'):
                if 0x62ad000<=p<0x62e3450:
                    indirect[hex(pc)]=[hex(p),ins[pc]]
                continue
            q=int(args,16)
            if q not in owners and q not in IMPORTS:
                continue
            if q==p:
                continue
            require(size==5 and data[pc-p] in (0xe8,0xe9) and pc+5+prev.word(data,pc-p+1)==q,
                    'call operand '+hex(pc))
            ref,=[n for o,t,n,a,z in fields[p] if o==pc-p+1 and t in (2,4) and z==-4 and a==q]
            target=IMPORTS[q] if q in IMPORTS else origin[q]['symbol']
            require(ref.removeprefix('.text.')==target,'edge '+hex(pc))
            calls[hex(pc)]=[hex(p),op,hex(q),target]
        require(last==p+len(data),'short decode '+hex(p))
    for v,(scan,decodepc) in prev.LEGACY.items():
        for pc in (scan,decodepc):
            require(calls[hex(pc)][2]==old['calls'][hex(pc)][1],'dispatch')
        if v>=5:
            for place,end in [(-50,'createDCtx'),(11,'freeDCtx')]:
                require(calls[hex(decodepc+place)][3]=='ZSTDv0'+str(v)+'_'+end,'dispatch lifetime')
    require(set(indirect)=={'0x62b1cec','0x62bbd5c','0x62c3ebb','0x62d0d5f','0x62d9850','0x62e2f2a'},
            'legacy indirect sites')
    for pc,want in {
        0x628d9a5:'cmp qword ptr [r12 + 0x75d8], 0',0x628d9ae:'jne 0x628de18',
        0x628de18:'mov r15, 0xffffffffffffffc0',0x628db01:'call 0x628c6e0',
        0x628db06:'cmp rax, -2',0x628db0c:'cmp rax, r15',0x628db15:'cmp rax, -1',
        0x628db1f:'mov r15, 0xffffffffffffffec',0x628dc4d:'sub r13, r15',0x628dc50:'sub rbx, r14',
        0x628dc57:'jmp 0x628cf50',0x628c758:'mov rax, 0xffffffffffffffff',
        0x62d1478:'cmp dword ptr [r9], 0xec30a435',0x62d9f98:'cmp dword ptr [r9], 0xec30a436',
        0x62e3276:'cmp dword ptr [r9], 0xec30a437',0x62e2ed2:'movups xmmword ptr [rax + 0x54e0], xmm2',
        0x62e2f2a:'call qword ptr [rax + 0x54e8]',0x60e4138:'cmp al, 0x40',0x60e413a:'je 0x60e4170',
        0x620e644:'je 0x620e6e0',0x620e6e0:'mov dword ptr [r9], 0xfd2fb528'}.items():
        require(ins[pc]==want,'guard '+hex(pc))
    for pc,q in {
        0x60e656f:0x60e5610,0x60e5686:0x60e40e0,0x60e4216:0x6219d50,0x60e4247:0x6218510,
        0x6219db3:0x62175d0,0x6218739:0x62175d0,0x6217777:0x620e580,
        0x6217c1f:0x620e580,0x628c744:0x62d1200,0x628c801:0x62e2f50,
        0x628c829:0x62d9d10}.items():
        require(calls[hex(pc)][2]==hex(q),'call chain '+hex(pc))
    base=0x979c00
    require(0x60e4127+prev.word(code[0x60e40e0],0x60e4123-0x60e40e0)==base,'writer table')
    writer=[hex(base+prev.word(prev.ro(e,base+i*4,4))) for i in range(8)]
    require([i for i,q in enumerate(writer) if q=='0x60e4170']==[7],'tag 7')
    trace=''.join(f'{pc:#x}  {s}\n'for pc,s in sorted(ins.items())
                  if any(lo<=pc<hi for lo,hi in RANGES) or hex(pc) in indirect)
    targets={}
    for site,basepc,table in [
        (0x62b1cec,0x62b1cc6,0x64da0a0),(0x62bbd5c,0x62bbd3e,0x64da0c0),
        (0x62c3ebb,0x62c3eae,0x64da0e0),(0x62d0d5f,0x62d0d42,0x64da100),
        (0x62d9850,0x62d9832,0x64da120)]:
        require(basepc+7+prev.word(e.body(basepc,7),3)==table,'indirect table')
        targets[hex(site)]=[e.slots[table],e.slots[table+8]]
    six=0x62b1cad+prev.word(e.body(0x62b1ca6,7),3)
    require(hex(six)==e.slots[0x64da0b0] and ins[0x62b1cc4]=='jb 0x62b1cd1','v02 direct X6 preload')
    targets['0x62b1cec'].append(hex(six))
    require(0x62e2e40+prev.word(e.body(0x62e2e38,8),4)==0x64da140,'allocator default')
    targets['0x62e2f2a']=[e.slots[0x64da148]]
    require(targets.keys()==indirect.keys(),'indirect coverage')

    # In v07 a repeat Huffman block specifically consumes a prior X4 table.
    timing=0x62e2501+prev.word(e.body(0x62e24fa,7),3)
    require(timing==0x9860e0 and ins[0x62e21f3]=='cmp dil, 1' and
            ins[0x62e251d]=='jae 0x62e2610' and calls['0x62e2619'][3]=='HUFv07_readDTableX2' and
            calls['0x62e252c'][3]=='HUFv07_readDTableX4','Huffman route')
    selector={}
    for n in [7680,7936]:
        q=(1+6+4*(1+n//32))*16//n
        a,b,c,d=unpack('<4I',prev.ro(e,timing+q*24,16))
        x2=a+b*(n>>8)
        x4=c+d*(n>>8)
        x4+=x4>>3
        require(q==2 and (x4<x2)==(n==7936),'Huffman crossover')
        selector[str(n)]=dict(q=q,x2=x2,x4=x4)
    return dict(writer=writer,transfers=calls,indirect=indirect,
                indirect_candidates=targets,huffman=selector),trace.encode()


def controls(e,models,loc,code,fields):
    # Exercise the actual validator on a wrong literal table, an exchanged
    # byte-identical body, a mismatched dispatch slot and an altered branch.
    bad=dict(loc)
    for v in [2,3]:
        bad[f'zstd_v0{v}','HUF_decodeStreamX4.isra.0']=loc[f'zstd_v0{5-v}','HUF_decodeStreamX4.isra.0']
    shifted=dict(loc)
    shifted['zstd_v07','.rodata.algoTime']+=4
    corrupt=dict(code)
    q=0x62e2710
    changed=bytearray(code[q])
    changed[0x62e292f-q]^=1
    corrupt[q]=changed
    rejected=[]
    def negative(mapping,bodies,signature):
        try:
            compare(e,models,mapping,bodies,fields)
        except ValueError as ex:
            require(str(ex).startswith(signature),'wrong control '+str(ex))
            rejected.append(str(ex))
            return
        raise ValueError('missed corruption '+signature)
    negative(bad,code,'graph destination')
    negative(shifted,code,'graph destination')
    negative(loc,corrupt,'prelink')
    original=e.slots[0x64da148]
    try:
        e.slots[0x64da148]=e.slots[0x64da140]
        negative(loc,code,'dynamic slot')
    finally:
        e.slots[0x64da148]=original
    return rejected


def inspect():
    e=prev.uw.load_target()
    models,loc,code,origin,fields,labels,imports,old=load_sources(e)
    graph=compare(e,models,loc,code,fields)
    rejected=controls(e,models,loc,code,fields)
    flow,excerpts=disassemble(e,code,origin,fields,labels,old)
    used=labels.keys() | WRITER.keys() | {prev.MULTI}
    doc=dict(target=TARGET,rejected=rejected,sections=MODEL,prior=MATRIX,imports=imports,graph=graph,
             code={hex(p):origin[p] for p in used},overlap=sorted(hex(p) for p in used
                    if hex(p) in old['bodies']),**flow)
    return doc,excerpts
