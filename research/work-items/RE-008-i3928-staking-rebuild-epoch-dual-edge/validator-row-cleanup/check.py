"""MIT. RE-008 #3928. Follow the snapshot slice unwind edge to its row."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

prior = Path(__file__).resolve().parent.parent/'delegation-snapshot'
with contextlib.redirect_stdout(io.StringIO()) as log:
    ds = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
f,node,it,pair = (ds[k] for k in ('f','node','it','pair'))
row,step,span = 0x45367e0,0x3905690,0x452bde0
pair['r']['RANGES']['validator_row'] = (row,155)
frames = node.fdes()
print('RE-008 #3928 #115',pair['r']['DIGEST'],f['sha'](log.getvalue().encode()))
for va,n in [(row,155),(step,938),(span,308)]:
    assert int(frames[va]['end'],16)==va+n
    print(frames[va])
for site,dest in [(span+284,row),(span+230,step)]:
    call = node.read(site,5)
    assert call[0]==232 and site+5+struct.unpack('<i',call[1:])[0]==dest
    print('caller',hex(site),call.hex(),hex(dest))
free = it['free']
assert node.relative(free)==0x635de30
print('sdallocx',hex(free),hex(node.relative(free)))

def place(va,body,plan):
    raw,refs = body
    target = node.read(va,len(raw))
    print(hex(va),raw.hex(),refs,plan,target.hex())
    placed = bytearray(raw)
    for (p,k,a,s),(off,kind,dest) in zip(refs,plan,strict=True):
        assert (p,k,a)==(off,kind,-4) and raw[p:p+4]==bytes(4)
        struct.pack_into('<i',placed,p,dest-va-p-4)
    assert placed==target and placed[:-1]!=target
    for p,_,dest in plan:
        bad=placed.copy()
        struct.pack_into('<i',bad,p,dest-va-p-3)
        assert bad!=target
    for i in range(len(raw)):
        placed[i]^=1
        assert placed!=target
        placed[i]^=1
    print('raw equal, placed, fields',sum(a==b for a,b in zip(raw,target)),len(raw),len(plan))

def trial(objs):
    def get(name):
        return f['body'](objs,name)
    def edge(name,p):
        s, = [s for q,k,a,s in get(name)[1] if (q,k,a)==(p,4,-4)]
        print('edge',name,p,s)
        return s
    ins = edge('maybe_snapshot',642)
    snapshot = edge(edge(ins,269),145)
    assert len(get(snapshot)[0])==1261
    slice_name = edge(snapshot,1102)
    assert slice_name==edge(snapshot,1113)==edge(snapshot,1221)
    assert len(get(slice_name)[0])==934
    name = edge(slice_name,909)
    assert '69drop_in_place' in name and 'ty..Validator' in name
    raw,refs = get(name)
    assert len(raw)==155 and refs[0][3]=='_rjem_sdallocx'
    iterator = edge(name,135)
    assert 'dying_next' in iterator
    place(row,(raw,refs),[(95,9,free),(135,4,step)])
    code,fields = get(iterator)
    assert len(code)==938 and code!=node.read(0x3909890,938)
    plan = [(229,9,free),(298,9,free)]+it['plan'][2:]
    for (_,k,_,sym),(_,_,dest) in zip(fields,plan,strict=True):
        if k==2:
            obj, = [o for o in objs if any(s==sym and i for s,_,i,_,_ in o.symbols)]
            index=obj.names.index(".data.rel.ro."+sym)
            record=obj.body(obj.heads[index])
            reloc, = [obj.body(h) for h in obj.heads if h[1]==4 and h[7]==index]
            pos,info,add=struct.unpack('<QQq',reloc)
            label,kind,sec,value,n=obj.symbols[info>>32]
            assert (pos,info&0xffffffff,add,kind,n)==(0,1,0,1,96)
            path=obj.body(obj.heads[sec])[value:value+n]
            assert record==node.read(dest,24) and struct.unpack('<QQ',record[:16])==(0,95)
            assert node.relative(dest)==0x43a956 and path[:-1]==node.read(0x43a956,95)
            assert path.endswith(b'/btree/navigate.rs\0') and record!=node.read(dest+1,24)
            print(hex(dest),record.hex(),reloc.hex(),label,path)
        else:
            assert sym==('_rjem_sdallocx' if dest==free else '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed')
    assert [p for p,*_ in fields]==[394,454,856,904,911,917,926,932]
    print('16 CGU iterator mismatch',code.hex(),fields)
    for line in log.getvalue().splitlines():
        if line.startswith(iterator.split('.llvm.')[0]+'.llvm.'):
            break
    else:
        raise AssertionError(iterator)
    assert log.getvalue().split(line+'\n',1)[1].splitlines()[4].startswith('match 0x3905690 ')
    print('two CGU matched symbol',line.split()[0])
    assert node.read(step,938)!=node.read(0x3909890,938)
    return raw,refs,code,fields

assert trial(ds['objs'])==trial(ds['build'](pair['read'])['writer'])
print('PASS two writer builds, shifted destinations, truncation and byte flips')
