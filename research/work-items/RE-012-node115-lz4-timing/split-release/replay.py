"""Compare the out-of-line writer form, keeping both builds independent."""
from pathlib import Path
import json, runpy, subprocess, sys, struct
from types import SimpleNamespace

here = Path(__file__).resolve().parent
parent = here.parent/'window-release'
w = SimpleNamespace(**runpy.run_path(str(parent/'replay.py')))
key, place = w.key, w.place
sha, read = place.sha, w.read
stream = 0x4770830
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md = Cs(CS_ARCH_X86,CS_MODE_64)
ctor=0x47710e0
assert len(read(ctor))==1402
for ins in md.disasm(read(ctor),ctor):
    if ins.address==0x47715e2:
        print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str)
        assert ins.mnemonic=="call" and int(ins.op_str,16)==0x4770650
        break
else:
    raise AssertionError("missing IP semaphore cleanup")
assert sha(read(stream))==w.prior['helpers'][str(stream)]['sha256']
assert sha(read(0x4770650))==next(row['target_body_sha256'] for row in w.registry['windows']
                                if row['start']==0x4770650)
for op,site in [(232,0x47706a5),(233,0x47706bb),(232,0x47706cd)]:
    off=site-0x4770650
    assert read(0x4770650)[off:off+5]==bytes([op])+struct.pack('<i',stream-site-5)
    print(hex(site),hex(stream))
previous=json.loads((parent/'results.json').read_text(encoding="utf-8"))
inputs={f.name:sha(f.read_bytes()) for f in [here/'split.rs',parent/'window.rs']}
expanded=(here/'split.rs').read_bytes().replace(b'include!("../window-release/window.rs");',
                                               (parent/'window.rs').read_bytes())

def build(directory,n):
    deps=Path(directory)/'release/deps'
    out=deps.parent/f'split{n}.o'
    cmd=['rustc','+1.95.0','--edition=2024','--crate-type=lib','-O','--emit=obj',
         '-Adead_code','-Crelocation-model=pie',f'-Cllvm-args=-inline-threshold={n}',
         f'-Cllvm-args=-inlinehint-threshold={n}','-L',f'dependency={deps}']
    for crate in ('node115_base','tikv_jemallocator'):
        lib,=deps.glob('lib'+crate+'-*.rlib')
        cmd.extend(['--extern',f'{crate}={lib}'])
        print(lib.name,sha(lib.read_bytes()))
    subprocess.run(cmd+[here/'split.rs','-o',out],check=True)
    print(n,sha(out.read_bytes()))
    return key.Object(out)

def compare(directory):
    control=build(directory,225)
    old=key.select([control],'..Record$GT$',0)[3]
    print('225 writer control',len(old))
    assert len(old)==132
    obj=build(directory,250)
    slots=w.layout.copy()
    rows=[]
    blob=bytearray()
    for label,frag,expected in [('registration','..Registration$GT$',0x47706e0),
                                ('optional buffered file','..Buffer$GT$',0x4770030),
                                ('writer','..Record$GT$',0x4770570),
                                ('optional stream','..Window$GT$',stream)]:
        _,sym,sec,raw=key.select([obj],frag,0)
        fields,bindings=[],[]
        for off,k,a,(name,*_) in obj.rela(sec):
            assert raw[off:off+4]==bytes(4) and a==-4 and k in (4,9)
            dest,=(v for f,v in slots.items() if f in name)
            assert (k==9)==(dest>=0x64df000)
            assert k==9 or dest in w.fdes or dest==0x63f0a50
            fields.append((off,dest+a))
            bindings.append(dict(offset=off,kind=k,addend=a,symbol=name,destination=dest,
                                 resolved=w.rel.get(dest) if k==9 else None))
        hits=[q for q,(n,_) in w.fdes.items() if n==len(raw) and place.link(raw,q,fields)==read(q)]
        print(label,len(raw),list(map(hex,hits)))
        va=min(hits,key=lambda q:abs(q-stream))
        assert va==expected
        if len(rows)<2:
            prev=previous['records'][len(rows)]
            assert raw.hex()==prev['raw'] and hits==prev['hits']
        slots[frag]=va
        target=read(va)
        placed=place.link(raw,va,fields)
        assert placed==target
        for i,(off,value) in enumerate(fields):
            bad=fields.copy()
            bad[i]=(off,value+1)
            assert place.link(raw,va,bad)!=target
            for prev in previous['records']:
                if value+4 in prev['hits']:
                    bad[i]=(off,prev['start']-4)
                    assert place.link(raw,va,bad)!=target
                    print('rejected other cleanup',hex(prev['start']),hex(va+off))
        for i in range(len(placed)):
            bad=bytearray(placed)
            bad[i]^=1
            assert bad!=target
        count=sum(x==y for x,y in zip(raw,target))
        print(hex(va),len(blob),count,len(raw),len(fields),'field shifts rejected, all byte mutations rejected')
        rows.append(dict(label=label,start=va,size=len(raw),offset=len(blob),fde=w.fdes[va][1],
            dependency='rust-core',symbol=sym,source_sha256=sha(expanded),
            source_body_sha256=sha(raw),raw=raw.hex(),target=target.hex(),raw_equal=count,
            placed_equal=len(raw),target_body_sha256=sha(target),bindings=bindings,hits=hits))
        blob.extend(placed)
    return dict(target_sha256=place.SHA,inputs=inputs,records=rows,control=old.hex()),blob

a,b=sys.argv[1:]
result,blob=compare(a)
assert (result,blob)==compare(b)
(here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
(here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
