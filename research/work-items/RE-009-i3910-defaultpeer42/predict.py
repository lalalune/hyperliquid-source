"""Regenerate all field values from compiler RELA and code outside six callbacks."""
from collections import Counter
from outside import *
from capture import u,mask
import sys


DEC=0x3916520
LEGACY=0x5468f60
DELEGATE=0x5469110
AUX=0x433cc10
TARGETS=sorted((*PEERS,*CONTROLS))
ANALYSIS=ROOT/'RE-002-node115-jemalloc-source-link/linked-comparison.json'


def sources():
    records=[]
    for name,digest in [
        ('uses.bin','1b175e54a0dcc7c097731e526af84530804e3924f9e1167d8e951ebeb356397d'),
        ('uses-opt.bin','4425ba6f545ed9e0ebdcb17291b26f23653350ec6e5da5d0613a10c0beae7405'),
        ('multi.bin','bebe6b8da05f63bcec563dcccfe8840fff89293d7238798c1bd6b95ed70259fb')]:
        raw=(HERE/name).read_bytes()
        check(sha(raw)==digest,'compiler object '+name)
        records.append(u.Object(raw))
    orig,o,m=records
    check(orig.section(3)==o.section(5)==(PROBE/'bodies.bin').read_bytes()[547:1082],
          'historical one-unit object')
    check(o.section(18)==(ROOT/'RE-001-node115-revm-default-arc-cleanup/objects.bin').read_bytes(),
          'independent 194-byte cleanup')
    check(o.section(5)!=m.section(5) and len(o.section(5))==len(m.section(5))==535,'other schedule')
    for idx,z in [(404,10),(517,18)]:
        check(o.syms[o.relocations(5)[idx][1]][2]==z,'named local call')
    return orig,o,m


def normalized_match(s,o,idx):
    return s.match(o.section(idx),tuple(sorted(o.relocations(idx))))


def loc_ok(s,o,idx,p):
    kind,symbol,add=o.relocations(idx)[0]
    _,_,section,val,_=o.syms[symbol]
    expected=o.section(idx)
    size=unpack_from('<Q',expected,8)[0]
    check(kind==1 and len(expected)==24 and section==28,'source location')
    if p not in s.dyn or s.get('.data.rel.ro',p,24)!=expected:
        return False
    return s.get('.rodata',s.dyn[p],size)==o.section(section)[val+add:val+add+size]


def table(s,o,idx,p,roles):
    check(o.section(idx)==s.get('.data.rel.ro',p,40),'table header')
    rel=o.relocations(idx)
    check({j for j in range(0,40,8) if p+j in s.dyn}==set(rel),'table slots')
    for k,expected in roles.items():
        kind,sym,add=rel[k]
        check((kind,add,o.syms[sym][2])==(1,0,expected),'compiler table roles')
    return [s.dyn[p+k]for k in sorted(rel)]


def static_tables(s,o):
    tables={}
    members=normalized_match(s,o,25)
    for clone in members:
        t=s.refs(clone)[22]
        if s.dyn.get(t)!=clone:
            continue
        slots=table(s,o,29,t,{0:25,24:27,32:24})
        if s.body(slots[3])==o.section(27) and s.body(slots[4])==o.section(24):
            tables[t]=slots
    standard=one({tuple(row[1:3]) for row in tables.values()},'static conversions')
    check(standard==(0x161be20,0x161bd80),'static conversion methods')
    return tables


def imports(s):
    # The alternate legacy and delegation decoders, and the persisted decoder,
    # use the same allocation, failed-allocation and cleanup slots.
    delegates=s.refs(DELEGATE)
    end=s.base['.rodata']+len(s.parts['.rodata'])
    zero=one((p for p in delegates.values() if s.base['.rodata']<=p<end and
              s.get('.rodata',p,1)==bytes(1)),'STOP byte')
    rows=[s.refs(q)for q in (LEGACY,DELEGATE,DEC)]
    def common(keys):
        return one((row[off]for row,cols in zip(rows,keys,strict=True)for off in cols),'common runtime')
    alloc=common([[179],[155,317],[372,567]])
    error=common([[344],[428,446],[397,743]])
    cleanup=common([[392,417],[470,497],[786,805,830]])
    resume=common([[411],[491],[824]])
    j=json.loads(ANALYSIS.read_bytes())
    check(j['target_sha256']==NODE,'allocator source')
    malloc,=[r for r in j['records']if r['builds'][0]['symbol']=='_rjem_malloc']
    check(s.dyn[alloc]==malloc['start'] and sha(s.body(malloc['start']))==malloc['sha256'],'malloc')
    check(s.dyn[cleanup]==0x1680cab and s.dyn[error]==0x141e251,'panic functions')
    entry=next(s.md.disasm(s.get('.plt',resume,16),resume))
    check(entry.mnemonic=='jmp' and entry.operands[0].mem.base==cs.x86.X86_REG_RIP and
          s.imports[resume+entry.size+entry.disp]=='_Unwind_Resume','unwind import')
    return {28:zero,'_rjem_je_malloc':alloc,'18handle_alloc_error':error,
            '16panic_in_cleanup':cleanup,'_Unwind_Resume':resume}


def hidden(fill,o):
    src={p:dict(raw=o.section(5))for p in TARGETS}
    s=Outside(fill,src)
    s.bounds={}
    for p in TARGETS:
        left,right,a,b=one((g for g in s.gaps if g[0]<p<g[1]),'FDE neighbors')
        check(b-a==16+len(o.frame(5,0)['cfa']),'FDE gap')
        first,last=s.lsda(left),s.lsda(right)
        sec='.gcc_except_table'
        base=s.base[sec]
        # Parse only the preceding live record and its alignment. Redact
        # every remaining byte through the next live record.
        prev=u.parse_lsda(s.parts[sec],first-base,last-base,lambda *_:None)
        start=first+((len(prev['raw'])+3)&~3)
        check(last-start>=len(o.section(7)),'LSDA gap')
        s.parts[sec][start-base:last-base]=bytes([fill])*(last-start)
        s.hidden.append((start,last))
        def cie(q):
            f=s.starts[q]
            return f+4-i32(s.get('.eh_frame',f+4,4))
        check(cie(left)==cie(right),'common exterior CIE')
        s.bounds[p]=(s.rows[p],a,cie(left),start,last)
    return s


def metadata(s,o,p):
    row,fde,cie,lo,hi=s.bounds[p]
    frame=o.frame(5,0)
    cfa=frame['cfa']
    span=len(o.section(5))
    hb=s.base['.eh_frame_hdr']
    index=pack('<ii',p-hb,fde-hb)
    lsda=o.section(7)
    check(cfa[:5]==b'\4'+bytes(4) and not o.relocations(7),'static exception program')
    alternatives=[]
    for pos in sorted(set((lo,hi-len(lsda)))):
        program=pack('<IIiI',12+len(cfa),fde+4-cie,p-fde-8,span)+cfa[:1]+pack('<i',pos-fde-17)+cfa[5:]
        alternatives.append(dict(lsda=pos,fde=program.hex()))
    return dict(row=row,index=index.hex(),fde=fde,cie=cie,gap=[lo,hi],section=lsda.hex(),
                boundary_hypotheses=alternatives)


def dynamic(s,tag,location,cleanup_group,domains):
    left,right=domains
    choices=[]
    for q,(obj,idx)in cleanup_group.items():
        refs=s.refs(q)
        actual=sorted(set(refs.values())&location)
        if len(actual)!=1 or not left<actual[0]<right:
            continue
        words=sorted(refs)
        # Each probe has exactly two copies of panic text, file position and
        # panic formatter. Confirm via its own relocation names and offsets.
        check(len(words)==10 and refs[words[2]]==refs[words[7]]==actual[0],'local cleanup position')
        check(refs[words[1]]==refs[words[6]] and refs[words[3]]==refs[words[8]],'local panic tuple')
        diag=refs[words[1]]
        check(s.get('.rodata',diag,60)==obj.section(obj.syms[obj.relocations(idx)[words[1]][1]][2]),
              'invalid state diagnostic')
        choices.append((q,actual[0],diag,refs[words[3]]))
    return one(choices,tag+' cleanup group')


def ingredients(s,orig,o,m):
    fixed=imports(s)
    pattern=o.section(31)
    at=s.parts['.rodata'].find(pattern)
    check(at>=0 and s.parts['.rodata'].count(pattern)==1,'unique empty hash')
    fixed[31]=s.base['.rodata']+at
    static=static_tables(s,o)
    path=one_file(s,o,47)
    diag={p for p,v in s.dyn.items() if v==path and loc_ok(s,o,47,p)}
    arcs={}
    for obj,idx in [(orig,18),(m,16),(o,18)]:
        for q in normalized_match(s,obj,idx):
            arcs[q]=(obj,idx)
    outer={}
    for q in normalized_match(s,m,10):
        t=s.refs(q)[44]
        if s.dyn.get(t+32)in TARGETS:
            outer[s.dyn[t+32]]=q
    check(sorted(outer)==TARGETS,'six outer adapters')
    inners=[]
    setters=normalized_match(s,o,3)
    check(setters==normalized_match(s,o,14),'paired setters')
    for q in normalized_match(s,o,10):
        t=s.refs(q)[48]
        if s.dyn.get(t+24)in setters and s.dyn.get(t+32)in setters:
            inners.append(q)
    return fixed,static,diag,arcs,outer,inners


def one_file(s,o,idx):
    _,sym,add=o.relocations(idx)[0]
    _,_,section,off,_=o.syms[sym]
    length=unpack_from('<Q',o.section(idx),8)[0]
    text=o.section(section)[add+off:add+off+length]
    pos=s.parts['.rodata'].find(text)
    check(pos>=0 and s.parts['.rodata'].count(text)==1,'location path')
    return s.base['.rodata']+pos


def bind(s,o,p,parts):
    fixed,statics,diag,arcs,outer,inners=parts
    q=outer[p]
    r=s.refs(q)
    t=r[44]
    shim,closure=table(s,o,36,t,{24:12,32:5})
    check(closure==p and shim in normalized_match(s,o,12) and s.refs(shim)=={12:p},'outer callback')
    check(loc_ok(s,o,34,r[51]),'outer location')
    inner=one((x for x in inners if s.refs(x)[55]==r[51]),'shared outer location')
    h=s.refs(inner)
    check(r[60]==h[64]and s.dyn[r[60]]==0x5c87d50,'common force')
    copy,setter=table(s,o,32,h[48],{24:14,32:3})
    check(setter!=copy and s.refs(setter)==s.refs(copy),'setter twins')
    z=s.refs(setter)
    check(loc_ok(s,o,38,z[51])and loc_ok(s,o,40,z[64]),'two unwrap locations')
    check(z[57]==z[70] and s.dyn[z[57]]==0x1680c10,'unwrap')
    bases=sorted(statics)
    i=bisect_left(bases,t)
    check(i>0,'preceding static table')
    left=bases[i-1]
    right=bases[i] if i<len(bases)else s.base['.data.rel.ro']+len(s.parts['.data.rel.ro'])
    check(left<min(h[48],t,r[51],z[51]) and max(h[48],t,r[51],z[51])<right,'table group')
    drop,loc,lit,fmt=dynamic(s,hex(q),diag,arcs,(left,right))
    check(s.dyn[fmt]==0x1680e80 and t<loc,'target formatter')
    check(s.refs(drop)[sorted(s.refs(drop))[5]]==fixed['_Unwind_Resume'],'cleanup PLT')
    symbols={**fixed,29:left,38:z[51],10:inner,46:lit,47:loc,18:drop,
             '13unwrap_failed':z[57],'9panic_fmt':fmt}
    info=dict(outer=q,adapter_table=t,shim=shim,outer_loc=r[51],once_slot=r[60],
              inner=inner,inner_table=h[48],setter=setter,copy=copy,unwrap=z[51],
              static_table=left,next_boundary=right,static_slots=statics[left],
              descriptor_candidates=sorted(x for x in diag if left<x<right),
              cleanup=drop,cleanup_size=s.sizes[drop],diagnostic=lit,panic_location=loc)
    return symbols,info


def encode(o,p,symbols):
    obj=o.section(5)
    result=bytearray(obj)
    records=[]
    for k,(kind,sym,add)in sorted(o.relocations(5).items()):
        name,_,idx,v,_=o.syms[sym]
        if idx:
            key=idx
            check(kind==(4 if idx in (10,18)else 2),'local relocation')
        else:
            label=o.text(name)
            key=one((x for x in symbols if isinstance(x,str)and label.endswith(x)),'import '+label)
            check(kind==(4 if key=='_Unwind_Resume'else 9),'external relocation')
        check(result[k:k+4]==bytes(4) and not v,'unpatched source')
        field=symbols[key]+v+add-p-k
        result[k:k+4]=pack('<i',field)
        records.append(dict(offset=k,operand=key,kind=kind,addend=add,
                            target=p+k+4+field,word=result[k:k+4].hex()))
    check(len(records)==16,'all fields')
    return dict(start=p,body=result.hex(),fields=records,sha256=sha(result))


def compute(fill):
    orig,o,m=sources()
    s=hidden(fill,o)
    parts=ingredients(s,orig,o,m)
    plan={}
    for p in TARGETS:
        symbols,info=bind(s,o,p,parts)
        plan[hex(p)]=dict(evidence=info,body=encode(o,p,symbols),frame=metadata(s,o,p))
    return dict(target=NODE,hidden=s.hidden,records=plan,
                static_tables=sorted(parts[1]),diagnostic_locations=sorted(parts[2]),
                arc_candidates=[[k,s.sizes[k]] for k in sorted(parts[3])],setters=parts[5])


def predict(record=False):
    x=compute(0xcc)
    blob=canon(x)
    check(blob==canon(compute(0x90)),'redaction sensitivity')
    if record:
        (HERE/'forecast.json').write_bytes(blob)
    check(blob==(HERE/'forecast.json').read_bytes(),'new forecast')
    print('PASS 6 hidden closures, 96 assigned fields, cc/90 agree',sha(blob))
    return x


if __name__=='__main__':
    check(sys.argv[1:]in ([],['--record']),'usage')
    predict(bool(sys.argv[1:]))
