"""Check #115 read clocks and exercise owned receive through the placed recorder source."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

here=Path(__file__).resolve().parent
prior=here.parent/'owned-completion'
sampler=here.parents[1]/'RE-012-node115-lz4-timing/sampler-placement'
base=runpy.run_path(str(here.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
place=base['place']
sha=place.sha
data,fdes,rel=place.image()
im=base['key'].image()
print(place.SHA,sys.version.split()[0],subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
rows=[]
for start,end,clock1,decode,clock2,sub,report,digest in [
    (0x5ab57a7,0x5ab5954,0x5ab57b6,0x5ab57d5,0x5ab58a9,0x5ab58dc,0x5ab594e,
     '874f0822b89df97cebe860c0aca8bacaf70be3da3e61747a6f1465cd699f295a'),
    (0x2b79aa3,0x2b79c41,0x2b79ab2,0x2b79ace,0x2b79b99,0x2b79bd2,0x2b79c3b,
     '49f302716f85ec96439f33e910e051cec44d3662cb359ef00caedf754afacad7')]:
    span=im.read(start,end-start)
    assert sha(span)==digest and im.fde(start)==im.fde(end-1)
    for pc,dest in [(clock1,0x5c842e0),(clock2,0x5c842e0),(sub,0x5c84210)]:
        assert dest in fdes and im.read(pc,5)==b'\xe8'+struct.pack('<i',dest-pc-5)
    for pc,slot,dest in [(decode,0x64e7790,0x477f8c0),(report,0x64e7798,0x47855c0)]:
        assert im.read(pc,6)==b'\xff\x15'+struct.pack('<i',slot-pc-6) and rel[slot]==dest
    for i in range(len(span)):
        bad=bytearray(span)
        bad[i]^=1
        assert sha(bad)!=digest
    print(hex(start),len(span),'single-bit changes rejected')
    rows.append(dict(start=start,end=end,fde=im.fde(start),bytes=span.hex(),
                     calls=[clock1,decode,clock2,sub,report]))
for at,x in [(0x451210,'00003043000030450000000000000000'),(0x450170,'00000000000030430000000000003045'),
             (0x458d50,struct.pack('<d',1e9).hex()),(0x459010,struct.pack('<d',float('inf')).hex())]:
    assert im.read(at,len(x)//2).hex()==x
    print(hex(at),x)
source=(sampler/'sample.rs').read_text(encoding="utf-8")
assert sha(source.encode())==json.loads((sampler/'results.json').read_text(encoding="utf-8"))['records'][0]['source_sha256']
sources=json.loads((prior/'results.json').read_text(encoding="utf-8"))['sources']
receiver=Path('src/node115-owned-tcp-receive/src/lib.rs')
original=receiver.read_text(encoding="utf-8")
assert sha(original.rsplit('\nimpl Receiver {',1)[0].encode())==sources[str(receiver)]
current={p:sha(Path(p).read_bytes()) for p in sources}
print('historical and live',sources[str(receiver)],current[str(receiver)])
out=Path('work/timed3911')
out.mkdir(exist_ok=True)
# One test crate grants private fixture access without editing recorder code.
test=(here/'check.rs').read_text(encoding="utf-8").replace('../owned-completion/check.rs',str(prior/'check.rs'))
(out/'test.rs').write_text(source+'\n'+(here/'boundary.rs').read_text(encoding="utf-8")+'\n'+test, encoding="utf-8")

def build(directory,variant=original):
    deps=Path(directory)/'release/deps'
    cmd=['rustc','+1.95.0','-O','-Cllvm-args=-disable-nounwind-inference','-L',str(out)]
    extern=[]
    (out/'receive.rs').write_text(variant, encoding="utf-8")
    for path,name in zip(sources,['node115_tcp_frame_plan','node115_lz4_decode','node115_owned_tcp_receive'],strict=True):
        lib=out/('lib'+name+'.rlib')
        live=Path(path)==receiver
        subprocess.run(cmd+['--edition','2024' if live else '2021','--crate-name',name,'--crate-type=rlib',
                            out/'receive.rs' if live else path,'-o',lib]+extern,check=True)
        extern+=['--extern',f'{name}={lib}']
    for crate in ('parking_lot','tikv_jemallocator'):
        lib,=deps.glob('lib'+crate+'-*.rlib')
        extern+=['--extern',f'{crate}={lib}']
    subprocess.run(cmd+['--edition=2024','--test',out/'test.rs','-L',f'dependency={deps}',
                        '-o',out/'check']+extern,check=True)
    subprocess.run(['objcopy','-O','binary','--only-section=.text',out/'check',out/'code'],check=True)
    if variant==original: print(directory,'test ELF',sha((out/'check').read_bytes()))
    return sha((out/'code').read_bytes())

a,b=sys.argv[1:]
first=build(a)
assert first==build(b)
print('two builds .text',first,flush=True)
subprocess.run([out/'check','--test-threads=1'],check=True)
for before,after in [('decoded.len(), wire.len()','wire.len(), decoded.len()'),
                     ('saturating_sub(start)','abs_diff(start)'),
                     ('elapsed.as_secs_f64()','elapsed.as_secs() as f64')]:
    assert original.count(before)==1
    build(a,original.replace(before,after))
    r=subprocess.run([out/'check','--exact','charge_before_selection_and_share_by_port'],capture_output=True)
    assert r.returncode==101 and b'charge_before_selection_and_share_by_port ... FAILED' in r.stdout
    print('incorrect variant rejected',after)
assert build(a)==first
(here/'results.json').write_text(json.dumps(dict(target_sha256=place.SHA,spans=rows,sources=current,
   recorder_sha256=sha(source.encode()),comparison='caller slices and Rust behavior'),indent=2)+'\n', encoding="utf-8")
