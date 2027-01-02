"""Three miscellaneous state drops and the landing pads that disambiguate them."""
from pathlib import Path
import json
import struct
import sys
sys.path.insert(0,'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target,ROOTS,refs,compare,sha,uw,a

assert __debug__ and sys.argv[2:] in ([],['--write'])
here = Path(__file__).resolve().parent
t = Target()
assert sha(t.data)==a.SHA
image = uw.Image(t.data)
print('Linux x86-64 #115',a.SHA)
F,P,R,O = 0x64df4a0,0x64df4c0,0x63f0a50,0x64df520
assert [t.relative[x] for x in (F,P,O)]==[0x635de30,0x1680cab,0x1681da0]
assert a.imports(t)[R]=='_Unwind_Resume'
def load():
    result = {}
    for f in (Path(sys.argv[1])).glob('field.field.*.rcgu.o'):
        e = uw.Object(f.read_bytes())
        for syms,sec,pos,n in e.functions():
            for name in syms:
                assert name not in result
                result[name]=e,sec,pos,e.body(sec,pos,n)[0]
    return result


def check(v,expected):
    name = symbols[v]
    e,sec,pos,code = objects[name]
    native = t.body(v)
    assert len(code)==len(native)
    rel = {k-pos:r for k,r in sorted(e.relocations(sec).items()) if pos<=k<pos+len(code)}
    observed = refs(t,v,native)
    assert list(rel)==list(observed)
    masks,links = [],[]
    for (k,(kind,s,add)),dst in zip(rel.items(),expected,strict=True):
        ins,d = observed[k]
        sym = e.symbol(s)
        assert dst==d and add==-4 and code[k:k+4]==bytes(4)
        record = dict(site=hex(ins.address),instruction=ins.bytes.hex(),destination=hex(d))
        assert kind==(9 if d in (F,P) else 4)
        assert names[d] in sym and symbols.setdefault(d,sym)==sym
        record['symbol']=sym
        masks.append(dict(offset=k,width=4,kind=kind,addend=add))
        links.append(record)
    result = compare(code,native,masks)
    assert result['relocation_qualified']
    assert not compare(bytes([code[0]^1])+code[1:],native,masks)['relocation_qualified']
    for k in rel:
        changed = bytearray(native)
        changed[k]^=1
        assert compare(code,changed,masks)['relocation_qualified']
        assert refs(t,v,changed)[k][1]!=observed[k][1]
    frame,target = e.frame(sec,pos),image.frame(v)
    assert set(uw.differences(frame,target)) <= {'cfa','personality'}
    assert (frame['personality'],target['personality']) in [(None,None),('rust_eh_personality','0x5cad7b0')]
    end = uw.program_end(frame['cfa'])
    assert end==uw.program_end(target['cfa']) and frame['cfa'][:end]==target['cfa'][:end]
    assert not any(frame['cfa'][end:]) and not any(target['cfa'][end:])
    assert 'range' in uw.differences(dict(frame,range=len(code)-1),target)
    r = dict(start=v,end=v+len(code),fde=hex(t.fdes[v]['fde']),target_body_sha256=sha(native),
             source_body_sha256=sha(code),symbol=name,comparison=result,relocations=masks,
             bindings=links,frame=target,source_frame=frame)
    if v in roots:
        peers = [x for x,row in t.fdes.items() if row['end']==x+len(code)]
        matches = sorted(x for x in peers if compare(code,t.body(x),masks)['relocation_qualified'])
        assert matches==roots
        assert [x for x in matches if [d for _,d in refs(t,x,t.body(x)).values()]==expected]==[v]
        print('peers',len(peers),'fixed',list(map(hex,matches)),'bound',hex(v))
        r.update(source_offset=0,peers=len(peers),fixed_matches=matches)
        doc['records'].append(r)
    else:
        r.update(source_hex=code.hex())
        doc['prior'].append(r)
    print(hex(v),len(code),'raw',result['raw_equal_bytes'],'fixed',result['non_relocation_bytes'],'fields',len(rel))
    return r


objects = load()
doc=dict(target_sha256=a.SHA,records=[],prior=[],gaps=[])
fields = ROOTS['0x3d25f00']['fields']
offsets = objects['offsets'][-1]
doc['offset_code'] = offsets.hex()
stores = [(i.operands[0].mem.disp,i.operands[1].imm) for i in t.disassemble(0,offsets)
          if i.mnemonic=='mov' and 'ptr [rdi' in i.op_str]
assert stores==[(8*j,f[0]) for j,f in enumerate(fields)]
print('compiled offsets', [hex(v) for _,v in stores])
root, = [s for s in objects if 'field..State' in s]
rows = [(0x302a250,0x302f9e0,0x300dd00,[0x3007980]),
        (0x3d0daa0,0x3d11e80,0x3cf46b0,[0x3cf1010,0x3d14c80]),
        (0x3f3cf40,0x3f423e0,0x3f287f0,[0x3f22170])]
roots = [v for v,*_ in rows]
symbols = dict.fromkeys(roots,root)
X,Y,N,S = 0x392e6b0,0x3933d10,0x39094e0,0x3935f50
names = {F:'_rjem_sdallocx',P:'panic_in_cleanup',R:'_Unwind_Resume',
         X:'BTreeMap',Y:'BTreeMap',N:'dying_next',S:'BTreeMap'}
assert not set(roots).intersection(t.relative.values())
def table(d):
    return [t.relative.get(d+j*8,x) for j,x in enumerate(struct.unpack('<5Q',t.read(d,40)))]
assert table(0x644b9b0)==[0x2c9b760,248,8,0x3d25f00,0x3d25e70]
assert table(0x64a8840)==[0x5637170,248,8,0x3d25f00,0x3d25e70]
assert [x for _,x in refs(t,0x3d25f00,t.body(0x3d25f00)).values()][:-2]==list(
    dict.fromkeys(int(r[1],16) for r in fields))
for off,slot,size,align,drop,visit,fresh in fields:
    assert table(int(slot,16))==[int(drop,16),size,align,int(visit,16),int(fresh,16)]
doc['projection']=fields
for visitor,key,value,width,align in [(0x3c601f0,0x6476bc0,0x6477958,16,8),
                                      (0x3c52c00,0x6476f08,0x6476ff8,36,4)]:
    assert {key,value} <= {d for _,d in refs(t,visitor,t.body(visitor)).values()}
    assert table(key)[1:3]==[20,1] and table(value)[1:3]==[width,align]
for v,triple,last,parents in rows:
    names.update({triple:'field..Triple',last:'field..M'})
    r=check(v,[X,F,F,F,F,N,Y,F,triple,S,last,R,P])
    r['incoming']=[]
    for src in parents:
        b=t.body(src)
        assert len(b)==3627
        disp=0x3908 if src==0x3d14c80 else 0x1de8
        sites=[i.address for i,d in refs(t,src,b).values() if d==v]
        assert sites==[src+0x991,src+0xe05]
        for site in sites:
            window=b[site-src-7:site-src+5]
            assert window[:7]==bytes.fromhex('488dbd')+struct.pack('<I',disp)
            r['incoming'].append([hex(src),sha(b),hex(site),window.hex()])
    check(triple,[F,F,F])
    check(last,[Y,F])
check(S,[N])
for dst in (X,Y,N):
    b=objects[symbols[dst]][-1]
    assert len(b)!=len(t.body(dst))
    print('gap',hex(dst),len(b),len(t.body(dst)))
    doc['gaps'].append([hex(dst),len(b),sha(b),len(t.body(dst)),sha(t.body(dst))])
for file,data in [('bodies.bin',objects[root][-1]),('census.json',json.dumps(doc,indent=2,default=bytes.hex, sort_keys=True).encode()+b'\n')]:
    if sys.argv[2:]:
        (here/file).write_bytes(data)
    assert (here/file).read_bytes()==data
