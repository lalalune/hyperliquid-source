"""Static measurements of the independent Linux links and retained sections."""
from predict_peer import *
sys.path.insert(0,'tools')
import unwind_compare_115 as uw


def compare(e,q,obj):
    n=len(obj['body'])//2
    require(e.fdes[q]['end']==q+n,'whole FDE')
    raw=e.body(q,n)
    buf=bytearray(raw)
    for k,s,kind,add in obj['fields']:
        buf[k:k+4]=bytes(4)
    require(buf==relaxed(obj),'instruction schedule')
    f=e.frame(q)
    require(bytes.fromhex(obj['cie'])==f['cie'] and bytes.fromhex(obj['fde'])[16:]==f['cfa'],
            'CIE or complete CFI '+hex(q))
    ls=bytes.fromhex(obj['lsda'])
    if ls:
        off=e._offset('.gcc_except_table',f['lsda_va'])
        require(e.data[off:off+len(ls)]==ls and ls.startswith(f['lsda'])and
                f['personality']=='rust_eh_personality','exception record')
    else:
        require(f['lsda'] is None and not f['personality'],'unexpected LSDA')
    return dict(pc=q,size=n,hash=digest(raw),fde=f['fde'],cie=f['cie_va'],lsda=f['lsda_va'],
                cfi=f['cfa'].hex(),sites=f['sites'])


def word_at(e,q,k):
    return q+k+4+outside.word(e.body(q+k,4))


def survey(e,targets):
    # Search every possible alignment, allow up to four bytes after the
    # signed word for immediate operands, then decode the enclosing FDE.
    sec=e.secs['.text']
    start=sec['address']
    code=e.data[sec['offset']:sec['offset']+sec['size']]
    order=sorted(e.fdes)
    decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    decoder.detail=True
    cache={}
    raw=[]
    accepted=defaultdict(list)
    for j in range(0,len(code)-3,1<<20):
        n=min(1<<20,len(code)-3-j)
        arr=np.ndarray((n,),dtype='<i4',buffer=code,offset=j,strides=(1,))
        addrs=arr+np.arange(n,dtype=np.int32)+start+j+4
        for q,size in targets.items():
            for x in np.flatnonzero((addrs>=q-4)&(addrs<q+size)):
                a=start+j+int(x)
                k=bisect_right(order,a)-1
                p=order[k]if k>=0 else 0
                key='outside indexed code'
                if p and a+4<=e.fdes[p]['end']:
                    if p not in cache:
                        length=e.fdes[p]['end']-p
                        ins=list(decoder.disasm(e.body(p,length),p))
                        require(sum(t.size for t in ins)==length,'truncated instruction census')
                        cache[p]=ins
                    key='unaligned word'
                    for t in cache[p]:
                        if not t.address<=a<t.address+t.size:continue
                        for op in t.operands:
                            if (op.type==cs.CS_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP and
                                t.address+t.disp_offset==a and t.disp_size==4):
                                dest=t.address+t.size+t.disp
                            elif (op.type==cs.CS_OP_IMM and t.address+t.imm_offset==a and t.imm_size==4
                                  and (t.group(cs.CS_GRP_CALL)or t.group(cs.CS_GRP_JUMP))):
                                dest=op.imm
                            else:
                                continue
                            if q<=dest<q+size:
                                key='edge'
                                accepted[q].append([p,a-p,t.mnemonic,dest-q])
                raw.append([q,a,p,int(addrs[x])-q,key])
    dyn=[]
    image=ELFFile(BytesIO(e.data))
    for name in ('.rela.dyn','.rela.plt'):
        for r in image.get_section_by_name(name).iter_relocations():
            if r['r_info_type']==8:
                for q,size in targets.items():
                    if q<=r['r_addend']<q+size:dyn.append([q,r['r_offset'],r['r_addend']-q])
    return dict(raw=sorted(raw),accepted={hex(q):accepted[q] for q in targets},relative=dyn)


def matching(e,obj):
    positions=[]
    n=len(obj['body'])//2
    for q,f in e.fdes.items():
        if q+n!=f['end']:continue
        buf=bytearray(e.body(q,n))
        for k,*_ in obj['fields']:buf[k:k+4]=bytes(4)
        if buf==relaxed(obj):
            positions.append(q)
    return sorted(positions)


def link_one(file,mode):
    data=file.read_bytes()
    e=uw.Image(data)
    bank0=bank()
    b=sources()
    labels={'join':b['join'],'stack':b['stack'],'result':b['result']}
    if mode=='controller':
        labels.update({k:z for k,z in bank0.items()if not k.startswith('stack_')})
    hits={k:matching(e,x)for k,x in labels.items()}
    records={key:[compare(e,q,labels[key])for q in pcs]for key,pcs in hits.items()}
    targets={q:len(b[k]['body'])//2 for k in ('stack','result')for q in hits[k]}
    census=survey(e,targets)
    incoming=census['accepted']
    edges=[]
    for q,n in targets.items():
        for p,k,op,delta in incoming[hex(q)]:
            require(op=='call'and delta==0,'unexpected live reference')
            edges.append([p,e.fdes[p]['end']-p,k,q,n])
    require(not census['relative'],'dynamic cleanup publication')
    if mode=='controller':
        expected=[(983,965,160),(964,946,160),(302,284,137)]*2
        require(len(hits['stack'])==2 and len(hits['result'])==1 and
                all(len(incoming[hex(q)])==2 for q in targets),'coalescing in both units')
        for k in ('injected','local','inline','controller','cold','cross','cold_job','cross_job','right'):
            require(len(hits[k])==2,'typed caller '+k)
    elif mode=='twin':
        expected=[(1278,1236,160),(1278,1260,137)]*2
        require(len(targets)==2,'joint twin')
    else:
        expected=[(1272,1230,160),(1272,1254,137),(1271,1253,137)]
        require(len(hits['join'])==1 and len(targets)==(4 if mode=='pin'else 2),'ordinary anchor')
    require(sorted((n,k,z)for p,n,k,q,z in edges)==sorted(expected),'linked cleanup graph '+mode)
    comments=ELFFile(BytesIO(data)).get_section_by_name('.comment').data().split(bytes(1))
    tags=[r.decode()for r in comments if r.startswith((b'rustc ',b'Linker:'))]
    return dict(mode=mode,sha=digest(data),hits=records,edges=sorted(edges),tags=tags,census=census,
                unused=[q for q in sorted(targets)if not incoming[hex(q)]])


def facts(record):
    rows=[]
    for d in record:
        roles={k:[(x['size'],x['cfi'],x['sites'])for x in v]for k,v in d['hits'].items()}
        rows.append((d['mode'],d['tags'],roles,sorted([n,k,z]for p,n,k,q,z in d['edges']),len(d['unused'])))
    return canon(rows)


def links(work):
    gc=work/'baseline-gc'
    return [link_one(x,k) for x,k in [(work/'baseline/ordinary','base'),
          (gc/'unused','unused'),(gc/'pin','pin'),(work/'no-bulk-twin/ordinary','twin'),
          (work/MODEL/'ordinary','controller')]]


if __name__=='__main__':
    work=Path(sys.argv[1])
    data=links(work)
    if sys.argv[2:]==['--record']:
        persist('links.json',data,True)
    else:
        require(facts(data)==facts(json.loads((HERE/'links.json').read_bytes())),'independent links')
    for r in data:
        print(r['mode'],r['sha'],'unused',list(map(hex,r['unused'])))
        print('calls',[(n,k,z)for p,n,k,r,z in r['edges']])
