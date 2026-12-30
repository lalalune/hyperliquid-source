"""MIT. RE-008 #3928. Replace the unit-valued nested map in the paired probe."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
prior = here.parent/'history-iterator'
with contextlib.redirect_stdout(io.StringIO()) as log:
    it = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
pair, node, f = (it[k] for k in ('pair','node','f'))
out, sha = f['out'], f['sha']
base = pair['w']['base']
inner = 0x3905690
pair['r']['RANGES'].update(delegation=(inner,938),validator=(0x3909890,938))
levels = [it['va'],0x3909890,inner]
frames = node.fdes()
print('RE-008 #3928 #115',pair['r']['DIGEST'])
for va in levels+[0x452bde0,0x3934c80]:
    print(frames[va])
for addr,code in [(0x452be96,'48c1e605'),(0x3934d02,'41bd40010000'),
                  (0x3934da9,'0fb78f3e010000'),(0x3934e9a,'bea0010000'),
                  (0x452bec6,'e8c5973dff')]:
    raw = node.read(addr,len(code)//2)
    assert raw.hex()==code
    print(hex(addr),code)
assert addr+5+struct.unpack('<i',raw[1:])[0]==inner
old = '[u8; 32], ()'
new = '[u8; 20], u64'
types = f['variant'](f['fragment']).replace(old,new)
writer = pair['write'].replace(old,new).replace('Option<[u8; 32]>','Option<[u8; 20]>')
assert types.count(new)==1 and writer.count(new)==2

def compare():
    for crate,text in [('ty',types),('writer',writer)]:
        (out/(crate+'.rs')).write_text(text, encoding="utf-8")
        flags = [x.replace('units=16','units=2') for x in pair['w']['FLAGS']]
        extra = [] if crate=='ty' else ['--extern','ty=libty.rlib']
        args = ['rustc','+1.95.0',*flags,*extra,crate+'.rs','-o','lib'+crate+'.rlib']
        print(' '.join(args),sha(text.encode()))
        subprocess.run(args,cwd=out,check=True)
    objs = [base.Object(m) for m in base.members((out/'libwriter.rlib').read_bytes())]
    matches = {}
    for obj in objs:
        for name,kind,index,_,size in obj.symbols:
            if not (kind==2 and index and 'dying_next' in name):
                continue
            assert size==938
            source,refs = f['body'](objs,name)
            print(name,source.hex(),refs)
            for va in levels:
                plan = it['plan'].copy()
                if va==inner:
                    plan[:2] = [(229,9,it['free']),(298,9,it['free'])]
                if [p for p,*_ in refs]!=[p for p,*_ in plan]:
                    print(hex(va),'wrong field offsets')
                    continue
                placed = bytearray(source)
                for (p,k,a,s),(off,typ,dest) in zip(refs,plan,strict=True):
                    assert (p,k,a)==(off,typ,-4) and source[p:p+4]==bytes(4)
                    if k==2:
                        it['location'](obj,s,dest)
                    else:
                        assert s==('_rjem_sdallocx' if dest==it['free'] else '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed')
                    struct.pack_into('<i',placed,p,dest-va-p-4)
                target = node.read(va,size)
                if placed!=target:
                    print(hex(va),'differences',sum(x!=y for x,y in zip(placed,target)))
                    continue
                assert va not in matches and placed[:-1]!=target
                for i in range(size):
                    placed[i]^=1
                    assert placed!=target
                    placed[i]^=1
                for p,_,dest in plan:
                    bad = placed.copy()
                    struct.pack_into('<i',bad,p,dest-va-p-3)
                    assert bad!=target
                print('match',hex(va),sum(x==y for x,y in zip(source,target)),size,plan,target.hex())
                matches[va]=(name,source,refs)
    assert set(matches)==set(levels) and len({r[0] for r in matches.values()})==3
    return matches

assert compare()==compare()
jem, = Path('work/i3928/model/target/release/build').glob('tikv-jemalloc-sys-*/out/lib/libjemalloc.a')
print('jemalloc',sha(jem.read_bytes()))
args = ['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=yes','-L','.',
        '--extern','ty=libty.rlib','--extern','writer=libwriter.rlib','-L',str(jem.parent.resolve()),
        '-lstatic=jemalloc','cases.rs']
print(' '.join(args).replace(str(jem.parent.resolve()),'<jemalloc>'))
(out/'cases.rs').write_bytes((here/'cases.rs').read_bytes())
subprocess.run(args,cwd=out,check=True)
print(subprocess.check_output([str(out/'cases')],text=True).strip())
print('PASS two builds, cross-level controls, truncation, bit flips and shifted destinations')

# Keep the writer comparison separate from the two-CGU iterator result.
build = f['build']
build.__globals__.update(types=types,write=writer)
result = build(pair['read'])
pair['compare'](result)
objs = result['writer']
def callee(name,offset):
    dest, = [s for p,k,a,s in f['body'](objs,name)[1] if (p,k,a)==(offset,4,-4)]
    return dest
insert = callee('maybe_snapshot',642)
for addr,expected,name in [(0x3934c80,1049,callee(callee(insert,351),53)),
                           (0x38f6d60,1261,callee(callee(insert,269),145))]:
    raw,refs = f['body'](objs,name)
    print('unmatched',hex(addr),name,len(raw),raw.hex(),refs)
    assert len(raw)==expected
    if addr==0x3934c80:
        for code in ('41bd40010000','0fb78f3e010000','bea0010000'):
            assert bytes.fromhex(code) in raw
