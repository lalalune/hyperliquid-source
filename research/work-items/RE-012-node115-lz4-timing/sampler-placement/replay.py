"""Build and place the #115 TCP codec sampler. No target execution."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']
sha = place.sha
data, fdes, rel = place.image()
im = key.image()
print(place.SHA,sys.version.split()[0],subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
sampler, hash_key, writer = 0x47855c0, 0x4767440, 0x4767140
old = bytes.fromhex((here.parent/'rebuilt.hex').read_text(encoding="utf-8"))[847:1684]
assert sha(old)=='47dd070c78378a5c1ecc132333fa4dc0023495de0a2538a451bed22b13d424a8'
print('historical extent',len(old))
assert rel[0x64e7798]==sampler
for pc in (0x5ab594e,0x2b79c3b,0x2b7a696,0x5ab5f70):
    assert im.read(pc,6)==b'\xff\x15'+struct.pack('<i',0x64e7798-pc-6)
    print('caller',hex(pc),im.fde(pc),im.read(pc,6).hex())
for site,path,line,col in [
        (0x64976d0,b'net_utils/src/tcp/lz4_stats.rs',68,18),
        (0x6497500,b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs',219,20)]:
    assert im.read(rel[site],len(path))==path
    assert im.read(site+8,16)==struct.pack('<QII',len(path),line,col)
assert [rel[s] for s in (0x64fdc70,0x6497580,0x6497588)]==[0x47834c0,0x47831e0,0x4783020]
assert '00000000064df508  0000000700000006 R_X86_64_GLOB_DAT      0000000000000000 memcpy@GLIBC_2.14' in subprocess.check_output(
    ['readelf','-Wr',place.NODE],text=True)
slots = {**key.GOT,0x64e1028:('draw',0x1562120),0x64e1020:('create',0x1548bb0),
         0x64e1010:('update',0x1547530),0x64e1370:('7Display3fmt',0x16882a0),
         0x64df6e8:('format_inner',0x141e3a0),0x64eb140:('reserve_rehash',0x47649a0)}
for other_growth in (0x64eb130,0x64eb148):
    del slots[other_growth]
direct = {'3MAP':0x64fdc70,'hash_one':hash_key,'Hasher5write':writer,
          'Display$GT$3fmt':0x47735c0,'_Unwind_Resume':0x63f0a50,'memcpy':0x64df508}
literals = {sampler:[(0x7e1c9e,3),(0x7e1c9c,2),(0x44f828,14),(0x452ea0,16),(0x450790,16),
                     (0x64976d0,0),(0x6497568,24),(0x6497500,24)],
            hash_key:[(0x4522f0,16),(0x4511c0,16)],writer:[]}

def build(directory):
    deps=Path(directory)/'release/deps'
    out=deps.parent/'sample.o'
    cmd=['rustc','+1.95.0','--edition=2024','-O','--crate-type=lib','--emit=obj',
         '-Cllvm-args=-disable-nounwind-inference','-L',f'dependency={deps}']
    for crate in ('parking_lot','tikv_jemallocator'):
        lib,=deps.glob('lib'+crate+'-*.rlib')
        cmd.extend(['--extern',f'{crate}={lib}'])
        print(lib.name,sha(lib.read_bytes()))
    subprocess.run(cmd+[here/'sample.rs','-o',out],check=True)
    print(directory,sha(out.read_bytes()))
    return key.Object(out)

def compare(obj):
    rows,blob=[],bytearray()
    for label,pc,size in [('sample',sampler,1098),('hash_one',hash_key,376),('Hasher5write',writer,471)]:
        _,symbol,sec,src=key.select([obj],label,0)
        assert fdes[pc][0]==size==len(src)
        target=im.read(pc,size)
        constants=iter(literals[pc])
        fields,records=[],[]
        for off,k,a,(name,s,v,n,_) in obj.rela(sec):
            assert src[off:off+4]==bytes(4) and k in (2,4,9)
            if 'anon' in name or 'LCPI' in name:
                va,width=next(constants)
                assert k==2 and a==(-5 if va==0x450790 else -4)
                assert obj.data[s][v:v+width]==im.read(va,width)
            elif k==9 and name!='memcpy':
                (va,dest),=((addr,d) for addr,(frag,d) in slots.items() if frag in name)
                assert rel[va]==dest and dest in fdes
            else:
                va,=(addr for frag,addr in direct.items() if frag in name)
            records.append([off,k,a,name,va,rel.get(va) if k==9 else None])
            fields.append((off,va+a))
        assert next(constants,None) is None
        placed=place.link(src,pc,fields)
        assert placed==target
        for i,(off,val) in enumerate(fields):
            bad=fields.copy()
            bad[i]=(off,val+1)
            assert place.link(src,pc,bad)!=target
        for i in range(size):
            bad=bytearray(placed)
            bad[i]^=1
            assert bad!=target
        hits=[addr for addr,(length,_) in fdes.items() if length==size and
              place.link(src,addr,fields)==im.read(addr,size)]
        assert pc in hits and (pc==writer or hits==[pc])
        print("hits",list(map(hex,hits)))
        raw=sum(x==y for x,y in zip(src,target))
        print(label,hex(pc),len(blob),raw,size,len(fields),'field shifts and',size,'bit flips rejected')
        rows.append(dict(label=label,symbol=symbol,start=pc,size=size,fde=fdes[pc][1],offset=len(blob),
                         raw_equal=raw,placed_equal=size,raw=src.hex(),source_body_sha256=sha(src),
                         target=target.hex(),target_body_sha256=sha(target),bindings=records,
                         source_sha256=sha((here/'sample.rs').read_bytes()),hits=hits))
        blob.extend(placed)
    growth=key.select([obj],'reserve_rehash',0)[3]
    print('growth excluded',len(growth),fdes[0x47649a0][0])
    return dict(target_sha256=place.SHA,records=rows,growth_size=len(growth)),blob

a,b=map(build,sys.argv[1:])
result,blob=compare(a)
assert (result,blob)==compare(b)
(here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
(here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
