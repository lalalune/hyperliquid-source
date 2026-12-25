"""Reproduce data from two compiler builds, then evaluate against file bytes and RELA."""
from struct import pack,unpack_from
from redact import check,sha,one,HERE,STAGE,CLONE,json,i32
from predict import masked
import byte_progress as bp


def reject(f):
    try:
        f()
    except (ValueError,KeyError):
        return True
    raise ValueError('control accepted')


def file_address(t,pattern):
    s=t.elf.secs['.rodata']
    raw=t.read(s['address'],s['size'])
    check(raw.count(pattern)==1,'nonunique literal '+repr(pattern))
    return s['address']+raw.index(pattern)


def bridge_functions(t,ref,pred):
    known=pred['retained']
    fields={r['offset']:r['destination']for r in pred['fields']}
    fields.update({int(k):v for k,v in known.items()})
    rows=[]
    tls=[]
    for k,r in ref['functions'].items():
        k=int(k)
        addr=fields[k]
        if t.section(addr)=='.got':
            addr=t.node.pointer[addr]
        n=t.elf.fdes[addr]['end']-addr
        source=bytes.fromhex(r['code'])
        actual=t.read(addr,n)
        refs=[]
        for q,(kind,add,name) in r['fields'].items():
            pos=int(q)
            item=dict(offset=pos,kind=kind,addend=add)
            if kind==22:
                check('WORKER_THREAD_STATE' in name,'worker TLS')
                item['relaxation']='gottpoff-ie-le'
                tls.append((name,i32(actual,pos)))
                damaged=bytearray(actual)
                damaged[pos-1]^=1
                reject(lambda:bp.compare(source,damaged,[item]))
            refs.append(item)
        c=bp.compare(source,actual,refs)
        check(c['relocation_qualified'],'fresh Rayon referent')
        rows.append(dict(pc=addr,offset=k,comparison=c,fields=refs,sha256=sha(actual)))
    check(len(tls)==2 and tls[0]==tls[1] and pack('<i',tls[0][1]).hex()==pred['proof']['worker_tls'],
          'TLS displacements')
    return dict(helpers=rows,tls=tls)


def capture_data(t,prediction,inputs):
    raw=(HERE/'compiler-objects.json').read_bytes()
    check(sha(raw)=='f9a0417a9d4c02ff1c51eea6bb00f4ca185bc947c7b399add8a3d49f984aea74','object capture')
    objs=json.loads(raw)
    from objects import comparable
    moved=(HERE/'moved-objects.json').read_bytes()
    check(sha(moved)=='09324c38ce8a00812abf8d27105b48408b3741ea2435f48d7e288725a1461480'
          and raw!=moved and comparable(objs)==comparable(json.loads(moved)),'moved capture')
    two,solo,direct=(objs[k]for k in ('two','one','direct'))
    # Compare both single-user controls, including a different 47-byte function.
    expected=inputs[STAGE]['raw']
    check(masked(bytes.fromhex(two['code']),(12,23))==expected,'two-user enum')
    other=bytes.fromhex(solo['code'])
    check(len(other)==len(expected) and masked(other,(9,20))!=expected,'one-user enum control')
    check(len(bytes.fromhex(direct['code']))==43,'direct control')
    code=bytes.fromhex(two['code'])
    check([two['start']+k+4+i32(code,k)for k in (12,23)]==two['tables'],'compiled stage references')
    lens=bytes.fromhex(two['constant'])
    names=[n.encode()for n in two['texts']]
    check(two['constant']==direct['constant'] and lens==pack('<6Q',*map(len,names)),'enum lengths')
    bridge=objs['bridge']
    original=bytes.fromhex(bridge['code'])
    known=prediction['plan'][hex(CLONE)]
    fields=[int(k)for k in bridge['fields']]
    check(masked(inputs[CLONE]['raw'],fields)==original and
          sorted(fields)==sorted([f['offset']for f in known['fields']]+list(map(int,known['retained']))),
          'fresh bridge')
    items=bridge['items']
    check(items['668']==items['693'] and not items['668']['fields'],'identical panic literals')
    literal=bytes.fromhex(items['668']['data'])
    check(literal==b'mid > len','split literal')
    payload=bytearray()
    records=[]
    labels={12:'Consensus stage Debug variant byte lengths',668:'Rayon split bounds panic message',
            675:'Rayon mutable slice split source location',700:'Rayon vector drain split source location'}
    def address(q,k):
        return one((f['destination'] for f in prediction['plan'][hex(q)]['fields']if f['offset']==k),
                   'placed operand')
    def record(q,k,b,section,relocs):
        a=address(q,k)
        target=t.read(a,len(b))
        check(t.section(a)==section,'section')
        dyn={p:(8,t.node.pointer[p])for p in range(a,a+len(b))if p in t.node.pointer}
        comp=bp.compare_data(b,target,relocs,dyn,a)
        check(comp['raw_equal'] and comp['relocation_qualified'],'captured data')
        for rel in relocs:
            bad=dict(rel,addend=rel['addend']+1)
            reject(lambda:bp.compare_data(b,target,[bad],dyn,a))
            reject(lambda:bp.compare_data(b,target,[],dyn,a))
        for i in range(len(b)):
            broken=bytearray(b)
            broken[i]^=1
            if a+i-i%8 in dyn:
                reject(lambda:bp.compare_data(broken,target,relocs,dyn,a))
            else:
                check(not bp.compare_data(broken,target,relocs,dyn,a)['relocation_qualified'],'literal mutation')
        records.append(dict(caller=q,operand=k,label=labels[k],section=section,address=a,source_offset=len(payload),
                     size=len(b),sha256=sha(b),target_body_sha256=sha(target),relocations=relocs,
                     comparison=comp,bit_flips=len(b),relocation_controls=2*len(relocs)))
        payload.extend(b)
    record(STAGE,12,lens,'.rodata',[])
    record(CLONE,668,literal,'.rodata',[])
    check(address(CLONE,668)==address(CLONE,693),'pooled literal')
    for k in (675,700):
        item=items[str(k)]
        b=bytes.fromhex(item['data'])
        path=item['path'].encode()
        check(item['fields']['0'][:2]==[1,0] and len(b)==24 and b[:8]==bytes(8) and
              path[-1]==0 and len(path)==unpack_from('<Q',b,8)[0]+1,'Rust Location')
        ptr=file_address(t,path[:-1])
        record(CLONE,k,b,'.data.rel.ro',[dict(offset=0,kind=8,width=8,addend=ptr)])
    # Recompute each stage pointer by grouping adjacent literals in the new compiler link.
    groups=[]
    for q,b in zip(two['addends'],names,strict=True):
        for start,seq,idx in groups:
            if start+len(seq)==q:
                seq.extend(b)
                idx.append(q)
                break
        else:
            groups.append((q,bytearray(b),[q]))
    addends={}
    for start,seq,idx in groups:
        at=file_address(t,bytes(seq))
        for q in idx:
            addends[q]=at+q-start
    table=address(STAGE,23)
    ptrs=bytes.fromhex(two['slots'])
    rels=[dict(kind=8,width=8,offset=k*8,addend=addends[q])for k,q in enumerate(two['addends'])]
    slots={table+r['offset']:(8,t.node.pointer[table+r['offset']])for r in rels}
    check(ptrs==t.read(table,len(ptrs)) and all(slots[table+r['offset']]==(8,r['addend'])for r in rels),
          'stage names and dynamic pointer slots')
    reject(lambda:bp.compare_data(ptrs,ptrs,rels,slots,table))
    controls=dict(rejected_all_relative_table=dict(address=table,relocations=rels),
                  one_user_n=len(other),direct_n=len(bytes.fromhex(direct['code'])),
                  two_user_n=len(code),bridge=bridge_functions(t,bridge,known))
    check(len(records)==4 and len(payload)==105,'data scope')
    return bytes(payload),records,controls
