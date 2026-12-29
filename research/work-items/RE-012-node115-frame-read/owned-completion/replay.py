"""RE-012 #3911. Static caller evidence and offline Rust completion tests."""
import json
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
parent = runpy.run_path(str(here.parent/'replay.py'))
place = runpy.run_path(str(here.parents[1]/'RE-012-node115-client-deadlines/reconnect-drop-placement/place.py'))
data,fdes,rel = place['image']()
sha = place['sha']
spans = {}
def verify(va, expected):
    actual = data[va-4096:va-4096+len(expected)]
    assert actual == expected, hex(va)
    spans[hex(va)] = actual.hex()
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        assert bad != expected

for at in (0x5ab43d4,0x5ab4bfe,0x5ab4d9d,0x5ab5536,0x5ab56ed,
           0x2b78924,0x2b7903f,0x2b791c6,0x2b7982f,0x2b799e9):
    verify(at,bytes.fromhex(parent['SPANS'][at]))
for gate,plain,args,decode,success,report,rpc in [
        (0x5ab57a7,0x5ab586c,0x5ab57c1,0x5ab57d5,0x5ab588a,0x5ab594e,True),
        (0x2b79aa3,0x2b79b32,0x2b79abd,0x2b79ace,0x2b79b7d,0x2b79c3b,False)]:
    verify(gate,bytes.fromhex('807b50000f84')+struct.pack('<i',plain-gate-10))
    verify(args,bytes.fromhex('488b4b28488b7368488b5370'))
    for call,slot,dest in [(decode,0x64e7790,0x477f8c0),(report,0x64e7798,0x47855c0)]:
        verify(call,b'\xff\x15'+struct.pack('<i',slot-call-6))
        assert rel[slot]==dest and dest in fdes
    branch = decode+(32 if rpc else 26)
    verify(branch,bytes.fromhex('4939c40f85')+struct.pack('<i',success-branch-9))
    verify(success,bytes.fromhex('4c8bb424d0000000488b43404889442418' if rpc else
                                 '4c8b7c2460488b43404889442428')+bytes.fromhex('488b43704889442408'))
    verify(report-12,bytes.fromhex('4883c7204c89')+bytes([0xf6 if rpc else 0xfe])+bytes.fromhex('488b542408'))
verify(0x47855db,bytes.fromhex('f048017010488b4708f048015010488b4710f048ff4010'))
rows=[]
for va in (0x5ab4390,0x2b788e0,0x477f8c0,0x47855c0):
    n,fde=fdes[va]
    rows.append(dict(start=va,size=n,fde=fde,target_sha256=sha(data[va-4096:va-4096+n])))
print(place['SHA'],len(spans),'spans',sum(len(v)//2 for v in spans.values()),'mutations rejected')
out=Path('work/owned3911')
out.mkdir(exist_ok=True)
sources=['src/node115-tcp-frame-plan/lib.rs','src/node115-lz4-decode/lib.rs',
         'src/node115-owned-tcp-receive/src/lib.rs']
def build(inputs=sources):
    cmd=['rustc','+1.95.0','-O','-L',str(out)]
    extern=[]
    for path,name in zip(inputs,['node115_tcp_frame_plan','node115_lz4_decode','node115_owned_tcp_receive']):
        lib=out/('lib'+name+'.rlib')
        subprocess.run(cmd+['--edition','2024' if name.endswith('receive') else '2021',
                            '--crate-name',name,'--crate-type=rlib',path,'-o',lib]+extern,check=True)
        extern+=['--extern',f'{name}={lib}']
    binary=out/'check'
    subprocess.run(cmd+['--edition=2024','--test',here/'check.rs','-o',binary]+extern,check=True)
    return sha(binary.read_bytes())
first=build()
assert first==build()
print('two builds',first,flush=True)
subprocess.run([out/'check','--test-threads=1'],check=True)
(here/'results.json').write_text(json.dumps(dict(target=place['SHA'],bodies=rows,spans=spans,
    sources={s:sha(Path(s).read_bytes()) for s in sources},comparison='static anchors only'),indent=2)+'\n', encoding="utf-8")
original=Path(sources[-1]).read_text(encoding="utf-8")
for old,new,test in [
        ('>= node115_tcp_frame_plan::CHUNK_BYTES','> node115_tcp_frame_plan::CHUNK_BYTES',
         'no_report_for_partial_or_failed_chunk'),
        ('decode(&payload, self.maximum)','decode(&payload, self.maximum.min(payload.len() as u64))',
         'original_limit_and_actual_length_are_distinct'),
        ('decoded: decoded.len(),','decoded: payload.len(),',
         'progress_precedes_success_even_on_short_tail')]:
    assert original.count(old)==1
    variant=out/'wrong.rs'
    variant.write_text(original.replace(old,new), encoding="utf-8")
    build([*sources[:2],variant])
    run=subprocess.run([out/'check','--exact',test],capture_output=True,text=True)
    assert run.returncode==101 and f'test {test} ... FAILED' in run.stdout
    print('rejected',new,'by',test)
assert build()==first
