"""Rebuild the large, unboxed owner reached from the ABCI restore path."""
from collections import Counter
from pathlib import Path
import json
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)

sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,refs,sha,uw,a,compare

assert __debug__ and sys.argv[2:] in ([],['--write'])
here = Path(__file__).resolve().parent
prior = here.parent/'RE-002-node115-perpdex-owner-drop'
t = Target()
assert sha(t.data)==a.SHA
print('node #115',a.SHA)
v,small = 0x3d14c80,0x3cf1010
previous = json.loads((prior/'records.json').read_bytes())
assert previous['target_sha256']==a.SHA
reference, = [r for r in previous['records'] if r['start']==small]
off = reference['source_offset']
short = (prior/'bodies.bin').read_bytes()[off:off+3627]
assert sha(short)==reference['source_body_sha256']
native = t.body(v)
assert len(native)==len(t.body(small))==len(short)==3627
print('range',hex(v),hex(t.fdes[v]['end']))
objects = {}
for f in sorted(Path(sys.argv[1]).glob('app.app.*.rcgu.o')):
    obj = uw.Object(f.read_bytes())
    for syms,sec,pos,n in obj.functions():
        for name in syms:
            objects.setdefault(name,[]).append((obj,sec,pos,obj.body(sec,pos,n)[0]))
symbol, = [s for s in objects if '5Outer' in s and '3F13Nt' in s and '2Gs' in s]
(e,sec,pos,code), = objects[symbol]
assert len(code)==3627
rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
current = refs(t,v,native)
old = refs(t,small,t.body(small))
assert list(rel)==list(current)==list(old)
assert t.relative[0x64df4a0]==0x635de30 and t.relative[0x64df4c0]==0x1680cab
assert a.imports(t)[0x63f0a50]=='_Unwind_Resume'
links,fields,changes = [],[],[]
support = {}
# The prior packet had blank symbol names at these local relocations.
local = {0xc00:'E512',0xcc3:'E288',0xd2e:'String',0xd3a:'M3938130',0xd46:'Kj2_',
         0xd6a:'M3932310',0xd76:'K16',0xd82:'Ayja_',0xd8e:'K18',0xd9a:'Ahj29_',
         0xdbe:'Ayj3_',0xdca:'Ayj4_',0xdd6:'E40',0xe19:'W29'}
for (k,(kind,s,add)),prior_link in zip(rel.items(),reference['resolution'],strict=True):
    ins,d = current[k]
    label = e.symbol(s)
    assert prior_link['offset']==k and prior_link['field_target']==old[k][1]
    if k in (0x478,0xd52):
        assert prior_link['symbol']=='n115_2ac2800' and label=='n115_2ab4180'
        assert (old[k][1],d)==(0x3d13650,0x3d0c700)
        changes.append(k)
    else:
        assert d==old[k][1]
        if k in local:
            assert not prior_link['symbol'] and 'drop_in_place' in label and local[k] in label
        else:
            assert label.split('.llvm.')[0]==prior_link['symbol']
    assert code[k:k+4]==bytes(4) and add==-4
    assert kind==(9 if d in (0x64df4a0,0x64df4c0) else 4)
    fields.append(dict(offset=k,width=4,kind=kind,addend=add))
    links.append(dict(site=hex(ins.address),instruction=ins.bytes.hex(),symbol=label,destination=hex(d)))
    if d in t.fdes and d not in support and d!=0x63f0a50:
        h = t.body(d)
        item = dict(destination=hex(d),symbol=label,target_size=len(h),target_sha256=sha(h))
        support[d]=item
        if label.startswith('n115_'):
            item['status']='stand-in'
        elif len(objects.get(label,[]))!=1:
            item['status']='unresolved symbol'
        else:
            obj,section,start,b = objects[label][0]
            item.update(source_size=len(b),source_sha256=sha(b))
            item['status']='extent'
            if len(b)==len(h):
                masks=[dict(offset=k0-start,width=4,kind=ty,addend=ad)
                       for k0,(ty,_,ad) in sorted(obj.relocations(section).items())
                       if start<=k0<start+len(b)]
                assert _strict_all(m['kind'] in (2,4,9) and m['addend']==-4 for m in masks)
                result=compare(b,h,masks)
                item.update(comparison=result,relocations=masks)
                item['status']='fixed' if result['relocation_qualified'] else 'different'
assert changes==[0x478,0xd52] and fields==reference['relocations']
assert [k for k,(_,d) in current.items() if d==0x3d13b50]==[0x12]
print('support',sorted(Counter(item['status'] for item in support.values()).items()))
print('stand-in operands',sum(i['symbol'].startswith('n115_') for i in links))
positive = compare(code,native,fields)
negative = compare(short,native,fields)
assert positive['relocation_qualified'] and not negative['relocation_qualified']
print('raw',positive['raw_equal_bytes'],'fixed',positive['non_relocation_bytes'],'fields',len(fields))
print('smaller owner fixed',negative['equal_non_relocation_bytes'])
assert not compare(bytes([code[0]^1])+code[1:],native,fields)['relocation_qualified']
for k in rel:
    bad=bytearray(native)
    bad[k]^=1
    assert compare(code,bad,fields)['relocation_qualified'] and refs(t,v,bad)[k][1]!=current[k][1]
peers = [x for x,r in t.fdes.items() if r['end']==x+len(code)]
matches = [x for x in peers if compare(code,t.body(x),fields)['relocation_qualified']]
assert matches==[v]
print('peers',len(peers),'fixed matches',list(map(hex,matches)))
frame,target = e.frame(sec,pos),uw.Image(t.data).frame(v)
assert set(uw.differences(frame,target)) <= {'cfa','personality'}
assert (frame['personality'],target['personality'])==('rust_eh_personality','0x5cad7b0')
end = uw.program_end(frame['cfa'])
assert end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]
assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
assert 'range' in uw.differences(dict(frame,range=len(code)-1),target)
incoming=[]
for src,site in [(0x3d13b10,0x3d13b17),(0x3c13610,0x3c136ca)]:
    b=t.body(src)
    ins,d=refs(t,src,b)[site-src+1]
    assert ins.address==site and d==v and ins.mnemonic=='call'
    assert b.count(bytes.fromhex('bec8420000'))==(2 if src==0x3d13b10 else 1)
    if src==0x3c13610:
        assert b[0x5b:0x60].hex()=='bfc8420000' and b[0x6e:0x73].hex()=='bac8420000'
    incoming.append(dict(start=hex(src),end=hex(src+len(b)),call=hex(site),body=b.hex()))
assert t.relative[0x64e73a0]==0x3c13610
record=dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
            source_body_sha256=sha(code),symbol=symbol,comparison=positive,relocations=fields,
            bindings=links,frame=target,source_frame=frame,peers=len(peers),source_offset=0)
doc=dict(target_sha256=a.SHA,records=[record],control=negative,incoming=incoming,support=list(support.values()))
for file,data in [('bodies.bin',code),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    assert (here/file).read_bytes()==data
