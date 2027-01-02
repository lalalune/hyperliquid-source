"""Rebuild the large, unboxed owner reached from the ABCI restore path."""
from collections import Counter
from pathlib import Path
import json
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,refs,sha,uw,a,compare

if not (__debug__ and sys.argv[2:] in ([],['--write'])):
    raise AssertionError()
here = Path(__file__).resolve().parent
prior = here.parent/'RE-002-node115-perpdex-owner-drop'
t = Target()
if not (sha(t.data)==a.SHA):
    raise AssertionError()
print('node #115',a.SHA)
v,small = 0x3d14c80,0x3cf1010
previous = json.loads((prior/'records.json').read_bytes())
if not (previous['target_sha256']==a.SHA):
    raise AssertionError()
reference, = [r for r in previous['records'] if r['start']==small]
off = reference['source_offset']
short = (prior/'bodies.bin').read_bytes()[off:off+3627]
if not (sha(short)==reference['source_body_sha256']):
    raise AssertionError()
native = t.body(v)
if not (len(native)==len(t.body(small))==len(short)==3627):
    raise AssertionError()
print('range',hex(v),hex(t.fdes[v]['end']))
objects = {}
for f in sorted(Path(sys.argv[1]).glob('app.app.*.rcgu.o')):
    obj = uw.Object(f.read_bytes())
    for syms,sec,pos,n in obj.functions():
        for name in syms:
            objects.setdefault(name,[]).append((obj,sec,pos,obj.body(sec,pos,n)[0]))
symbol, = [s for s in objects if '5Outer' in s and '3F13Nt' in s and '2Gs' in s]
(e,sec,pos,code), = objects[symbol]
if not (len(code)==3627):
    raise AssertionError()
rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
current = refs(t,v,native)
old = refs(t,small,t.body(small))
if not (list(rel)==list(current)==list(old)):
    raise AssertionError()
if not (t.relative[0x64df4a0]==0x635de30 and t.relative[0x64df4c0]==0x1680cab):
    raise AssertionError()
if not (a.imports(t)[0x63f0a50]=='_Unwind_Resume'):
    raise AssertionError()
links,fields,changes = [],[],[]
support = {}
# The prior packet had blank symbol names at these local relocations.
local = {0xc00:'E512',0xcc3:'E288',0xd2e:'String',0xd3a:'M3938130',0xd46:'Kj2_',
         0xd6a:'M3932310',0xd76:'K16',0xd82:'Ayja_',0xd8e:'K18',0xd9a:'Ahj29_',
         0xdbe:'Ayj3_',0xdca:'Ayj4_',0xdd6:'E40',0xe19:'W29'}
for (k,(kind,s,add)),prior_link in zip(rel.items(),reference['resolution'],strict=True):
    ins,d = current[k]
    label = e.symbol(s)
    if not (prior_link['offset']==k and prior_link['field_target']==old[k][1]):
        raise AssertionError()
    if k in (0x478,0xd52):
        if not (prior_link['symbol']=='n115_2ac2800' and label=='n115_2ab4180'):
            raise AssertionError()
        if not ((old[k][1],d)==(0x3d13650,0x3d0c700)):
            raise AssertionError()
        changes.append(k)
    else:
        if not (d==old[k][1]):
            raise AssertionError()
        if k in local:
            if not (not prior_link['symbol'] and 'drop_in_place' in label and local[k] in label):
                raise AssertionError()
        else:
            if not (label.split('.llvm.')[0]==prior_link['symbol']):
                raise AssertionError()
    if not (code[k:k+4]==bytes(4) and add==-4):
        raise AssertionError()
    if not (kind==(9 if d in (0x64df4a0,0x64df4c0) else 4)):
        raise AssertionError()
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
                if not (all(m['kind'] in (2,4,9) and m['addend']==-4 for m in masks)):
                    raise AssertionError()
                result=compare(b,h,masks)
                item.update(comparison=result,relocations=masks)
                item['status']='fixed' if result['relocation_qualified'] else 'different'
if not (changes==[0x478,0xd52] and fields==reference['relocations']):
    raise AssertionError()
if not ([k for k,(_,d) in current.items() if d==0x3d13b50]==[0x12]):
    raise AssertionError()
print('support',sorted(Counter(item['status'] for item in support.values()).items()))
print('stand-in operands',sum(i['symbol'].startswith('n115_') for i in links))
positive = compare(code,native,fields)
negative = compare(short,native,fields)
if not (positive['relocation_qualified'] and not negative['relocation_qualified']):
    raise AssertionError()
print('raw',positive['raw_equal_bytes'],'fixed',positive['non_relocation_bytes'],'fields',len(fields))
print('smaller owner fixed',negative['equal_non_relocation_bytes'])
if not (not compare(bytes([code[0]^1])+code[1:],native,fields)['relocation_qualified']):
    raise AssertionError()
for k in rel:
    bad=bytearray(native)
    bad[k]^=1
    if not (compare(code,bad,fields)['relocation_qualified'] and refs(t,v,bad)[k][1]!=current[k][1]):
        raise AssertionError()
peers = [x for x,r in t.fdes.items() if r['end']==x+len(code)]
matches = [x for x in peers if compare(code,t.body(x),fields)['relocation_qualified']]
if not (matches==[v]):
    raise AssertionError()
print('peers',len(peers),'fixed matches',list(map(hex,matches)))
frame,target = e.frame(sec,pos),uw.Image(t.data).frame(v)
if not (set(uw.differences(frame,target)) <= {'cfa','personality'}):
    raise AssertionError()
if not ((frame['personality'],target['personality'])==('rust_eh_personality','0x5cad7b0')):
    raise AssertionError()
end = uw.program_end(frame['cfa'])
if not (end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]):
    raise AssertionError()
if not (not any(frame['cfa'][end:]) and not any(target['cfa'][end:])):
    raise AssertionError()
if not ('range' in uw.differences(dict(frame,range=len(code)-1),target)):
    raise AssertionError()
incoming=[]
for src,site in [(0x3d13b10,0x3d13b17),(0x3c13610,0x3c136ca)]:
    b=t.body(src)
    ins,d=refs(t,src,b)[site-src+1]
    if not (ins.address==site and d==v and ins.mnemonic=='call'):
        raise AssertionError()
    if not (b.count(bytes.fromhex('bec8420000'))==(2 if src==0x3d13b10 else 1)):
        raise AssertionError()
    if src==0x3c13610:
        if not (b[0x5b:0x60].hex()=='bfc8420000' and b[0x6e:0x73].hex()=='bac8420000'):
            raise AssertionError()
    incoming.append(dict(start=hex(src),end=hex(src+len(b)),call=hex(site),body=b.hex()))
if not (t.relative[0x64e73a0]==0x3c13610):
    raise AssertionError()
record=dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
            source_body_sha256=sha(code),symbol=symbol,comparison=positive,relocations=fields,
            bindings=links,frame=target,source_frame=frame,peers=len(peers),source_offset=0)
doc=dict(target_sha256=a.SHA,records=[record],control=negative,incoming=incoming,support=list(support.values()))
for file,data in [('bodies.bin',code),('census.json',json.dumps(doc,indent=2,default=bytes.hex).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    if not ((here/file).read_bytes()==data):
        raise AssertionError()
