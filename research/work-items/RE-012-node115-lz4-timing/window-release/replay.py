"""Place the three rust-core cleanup bodies reached from TCP timing growth."""
from pathlib import Path
import json, runpy, subprocess, sys, struct

here = Path(__file__).resolve().parent
items = here.parents[1]
base = runpy.run_path(str(items/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']
data, fdes, rel = place.image()
sha = place.sha
source = here/'window.rs'
prior = json.loads((items/'RE-002-node115-hashbrown-timing-growth-link/linked-comparison.json').read_text(encoding="utf-8"))
assert prior['target_sha256']==place.SHA
print(place.SHA,sys.version.split()[0],subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
def read(pc):
    return data[pc-4096:pc-4096+fdes[pc][0]]
def direct(pc, dest):
    assert data[pc-4096:pc-4096+5]==b'\xe8'+struct.pack('<i',dest-pc-5)
    print('call',hex(pc),hex(dest))
pc = 0x4763890
assert sha(read(pc))==prior['helpers'][str(pc)]['sha256']
for addr in (0x4763805,0x476382d):
    direct(addr,pc)
assert read(0x47637b0)[107:112]==b'\xe9'+struct.pack('<i',pc-0x4763820)
assert rel[0x64e10a0]==0x1570bf0 and rel[0x64eb140]==0x47649a0
assert '00000000064dfe78  0000001100000006 R_X86_64_GLOB_DAT      0000000000000000 close@GLIBC_2.2.5' in subprocess.check_output(['readelf','-Wr',place.NODE],text=True)
layout = {'6writer':0x14c3950,'9flush_buf':0x1533e80,'io..error..Error':0x14c4d00,
          'Buffer$u20$as':0x4779700,'_rjem_sdallocx':0x64df4a0,'close':0x64dfe78,
          'Registration$u20$as':0x64e10a0,'_Unwind_Resume':0x63f0a50,
          'panic_in_cleanup':0x64df4c0}
registry = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
for va in (0x14c3950,0x1533e80,0x14c4d00,0x4779700,0x47637b0,0x47649a0):
    row, = (w for w in registry['windows'] if w['start']==va)
    assert sha(read(va))==row['target_body_sha256']
    print(hex(va),row['id'])

def build(directory,n):
    deps=Path(directory)/'release/deps'
    out=deps.parent/f'window{n}.o'
    cmd=['rustc','+1.95.0','--edition=2024','--crate-type=lib','-O','--emit=obj',
         '-Adead_code','-Crelocation-model=pie',f'-Cllvm-args=-inline-threshold={n}',
         f'-Cllvm-args=-inlinehint-threshold={n}','-L',f'dependency={deps}']
    for crate in ('node115_base','tikv_jemallocator'):
        lib,=deps.glob('lib'+crate+'-*.rlib')
        cmd.extend(['--extern',f'{crate}={lib}'])
        print(lib.name,sha(lib.read_bytes()))
    subprocess.run(cmd+[source,'-o',out],check=True)
    print(n,sha(out.read_bytes()))
    return key.Object(out)

def compare(directory):
    neg=build(directory,225)
    size=len(key.select([neg],'..Window$GT$',0)[3])
    print('225 control',size)
    assert size!=369
    obj=build(directory,250)
    slots=layout.copy()
    blob=bytearray()
    rows=[]
    for label,frag,expected in [('registration','..Registration$GT$',0x4763840),
                                ('optional buffered file','..Buffer$GT$',0x4763620),
                                ('optional daily stream','..Window$GT$',pc)]:
        _,symbol,sec,src=key.select([obj],frag,0)
        fields,bindings=[],[]
        for off,k,a,(name,*_) in obj.rela(sec):
            assert src[off:off+4]==bytes(4) and a==-4 and k in (4,9)
            va,=(v for f,v in slots.items() if f in name)
            assert (k==9)==(va>=0x64df000)
            assert k==9 or va in fdes or va==0x63f0a50
            fields.append((off,va+a))
            bindings.append(dict(offset=off,kind=k,addend=a,symbol=name,destination=va,
                                 resolved=rel.get(va) if k==9 else None))
        hits=[q for q,(n,_) in fdes.items() if n==len(src) and place.link(src,q,fields)==read(q)]
        print(label,len(src),list(map(hex,hits)))
        va=min(hits,key=lambda q:abs(q-pc))
        assert va==expected
        slots[frag]=va
        placed=place.link(src,va,fields)
        target=read(va)
        assert placed==target
        for i,(off,v) in enumerate(fields):
            shifted=fields.copy()
            shifted[i]=(off,v+1)
            assert place.link(src,va,shifted)!=target
        for i in range(len(src)):
            bad=bytearray(placed)
            bad[i]^=1
            assert bad!=target
        raw=sum(x==y for x,y in zip(src,target))
        print(hex(va),len(blob),raw,len(src),len(fields),'operand shifts rejected, one mutation per byte rejected')
        rows.append(dict(label=label,start=va,size=len(src),offset=len(blob),fde=fdes[va][1],
            dependency='rust-core',symbol=symbol,source_sha256=sha(source.read_bytes()),
            source_body_sha256=sha(src),raw=src.hex(),target=target.hex(),raw_equal=raw,
            placed_equal=len(src),target_body_sha256=sha(target),bindings=bindings,hits=hits))
        blob.extend(placed)
    return dict(target_sha256=place.SHA,records=rows),blob

if __name__=='__main__':
    a,b=sys.argv[1:]
    result,blob=compare(a)
    assert (result,blob)==compare(b)
    (here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
    (here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
