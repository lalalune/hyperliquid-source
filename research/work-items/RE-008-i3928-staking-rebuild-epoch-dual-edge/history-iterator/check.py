"""MIT. RE-008 #3928. Resolve the history destructor's consuming tree iterator."""
from pathlib import Path
import contextlib
import io
import runpy
import struct
import subprocess

prior = Path(__file__).resolve().parent.parent / 'history-ownership'
with contextlib.redirect_stdout(io.StringIO()) as log:
    base = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
f, node, va = (base[k] for k in ('f','node','step'))
pair = f['pair']
print('RE-008 #3928 #115', pair['r']['DIGEST'], node.fdes()[va])
print(subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
target = node.read(va,938)
print('target',target.hex())
for origin, offsets in [(base['tree'],[98,156]),(base['guard'],[17,76])]:
    for offset in offsets:
        addr = origin+offset
        data = node.read(addr-1,5)
        assert data[0]==232 and addr+4+struct.unpack('<i',data[1:])[0]==va
        print('caller',hex(addr-1),data.hex())
free, unwrap = 0x64df4a0,0x64df830
for slot,dest in [(free,0x635de30),(unwrap,0x1680c10)]:
    assert node.relative(slot)==dest
    print('slot',hex(slot),hex(dest))
plan = [(233,9,free),(302,9,free),(499,9,free),(904,9,free),
        (911,2,0x646ebc0),(917,9,unwrap),(926,2,0x646ec38),(932,9,unwrap)]

def location(obj,name,dest):
    index = obj.names.index(name)
    raw = obj.body(obj.heads[index])
    assert raw == node.read(dest,24)
    reloc, = [obj.body(h) for h in obj.heads if h[1]==4 and h[7]==index]
    pos,info,add = struct.unpack('<QQq',reloc)
    sym,kind,section,value,_ = obj.symbols[info>>32]
    assert (pos,info&0xffffffff,kind)==(0,1,3)
    ptr,length,line,col = struct.unpack('<QQII',raw)
    assert ptr==0 and length==95 and node.relative(dest)==0x43a956
    start = value+add
    path = obj.body(obj.heads[section])[start:start+length]
    assert path==node.read(0x43a956,length) and path.endswith(b'/btree/navigate.rs')
    print('location',hex(dest),raw.hex(),reloc.hex(),start,path,line,col)
    assert path[:-1]!=node.read(0x43a956,length) and raw!=node.read(dest+1,24)
    return raw,path

def compare():
    out = f['out']
    flags = [x.replace('units=16','units=2') for x in pair['w']['FLAGS']]
    for crate,text in [('ty',f['variant'](f['fragment'])),('writer',pair['write'])]:
        (out/(crate+'.rs')).write_text(text, encoding="utf-8")
        extra = [] if crate=='ty' else ['--extern','ty=libty.rlib']
        args = ['rustc','+1.95.0',*flags,*extra,crate+'.rs','-o','lib'+crate+'.rlib']
        print(' '.join(args),f['sha'](text.encode()))
        subprocess.run(args,cwd=out,check=True)
    parser = pair['w']['base']
    objs = [parser.Object(m) for m in parser.members((out/'libwriter.rlib').read_bytes())]
    results = []
    for obj in objs:
        for name,kind,index,_,size in obj.symbols:
            if not (kind==2 and index and 'dying_next' in name):
                continue
            assert size==938
            source,refs = f['body'](objs,name)
            print(name,source.hex(),refs)
            placed = bytearray(source)
            data = []
            for (p,k,a,s),(off,typ,dest) in zip(refs,plan,strict=True):
                assert (p,k,a)==(off,typ,-4) and source[p:p+4]==bytes(4)
                if k==2:
                    data.append(location(obj,s,dest))
                else:
                    assert s==('_rjem_sdallocx' if dest==free else '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed')
                struct.pack_into('<i',placed,p,dest-va-p-4)
            diff = [i for i,(x,y) in enumerate(zip(placed,target)) if x!=y]
            print('raw',sum(x==y for x,y in zip(source,target)),'placed differences',diff)
            if not diff:
                assert name in log.getvalue() and placed[:-1]!=target
                for p,_,dest in plan:
                    bad = placed.copy()
                    struct.pack_into('<i',bad,p,dest-va-p-3)
                    assert bad!=target
                for i in range(size):
                    placed[i]^=1
                    assert placed!=target
                    placed[i]^=1
            results.append((len(diff),name,source,refs,data))
    assert sorted(r[0] for r in results)==[0,86,86]
    return results

assert compare()==compare()
print('PASS two builds, two wrong types, shifted fields, bit flips, truncated code and path, shifted records')
