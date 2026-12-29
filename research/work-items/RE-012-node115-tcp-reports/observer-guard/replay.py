"""Static guard bindings and a synthetic first-use trace."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']
data, fdes, rel = place.image()
im = key.image()
print('RE-012 #3911', place.SHA, sys.version.split()[0])
command = ['rustc', '+1.95.0', '--edition=2021', '-O', str(HERE/'guard.rs')]
objects = []
for suffix in ('a', 'b'):
    path = Path('work/observer-'+suffix+'.o')
    subprocess.run(command+['--crate-type=lib', '--emit=obj', '-o', path], check=True)
    objects.append(path.read_bytes())
    obj = key.Object(path)
assert objects[0] == objects[1]
print('two objects', place.sha(objects[0]))
_, _, entry, code = key.select([obj], 'prepare_reporter', 0)
_, name, shim, src = key.select([obj], 'vtable.shim', 0)
_, _, closure, body = key.select([obj], 'Once9call_once', 0)
refs = list(obj.rela(entry))
assert [(r[0], r[1], r[2]) for r in refs] == [(2,2,-4),(33,2,-4),(40,2,-4),(47,2,-4),(60,9,-4)]
assert refs[0][3] == refs[1][3] and 'Once4call' in refs[4][3][0]
assert obj.data[refs[0][3][1]] == im.read(0x64f03d8, 4) == bytes([3,0,0,0])
table = refs[2][3][1]
assert obj.data[table] == im.read(0x6401200, 40) == struct.pack('<5Q', 0,8,8,0,0)
assert [(i,k,a,s[1]) for i,k,a,s in obj.rela(table)] == [(24,1,0,shim),(32,1,0,closure)]
pc, callback = rel[0x6401218], rel[0x6401220]
assert (pc, callback) == (0x15d8690, 0x15d2fb0)
assert [(i,k,a,s[1]) for i,k,a,s in obj.rela(shim)] == [(12,4,-4,closure)]
n = fdes[pc][0]
row = dict(start=pc, end=pc+n, symbol=name, target_body_sha256=place.sha(im.read(pc,n)))
result, linked = place.compare(data, fdes, src, row, [[(12,callback-4)]])
assert result['hits'] == [(hex(pc),0)]
result.update(compiler=src.hex(), trials=len(result['trials']))
assert place.link(src, pc, [(12,pc-4)]) != linked
assert rel[0x6401480] == 0x4326c1 and im.read(0x4326c1,14) == b'base/src/lu.rs'
assert im.read(0x6401488,16) == struct.pack('<QII',14,215,36)
assert rel[0x64df9f0] == 0x5c87d50
bindings = [0x64f03d8,0x64f03d8,0x6401200,0x6401480,0x64df9f0]
fields = [(r[0], v-4) for r,v in zip(refs, bindings, strict=True)]
blocks = []
for start, check, cold, resume, spawn in [
    (0x4780990,0x47809f6,0x4780a3d,0x4780a00,0x4780a1b),
    (0x47833c0,0x478340f,0x4783456,0x4783419,0x4783434),
]:
    assert start < check < resume < spawn < cold < start+fdes[start][0]-50
    assert im.read(check,9) == place.link(code,check,fields)[:9]
    assert resume+im.read(check+9,1)[0] == cold
    expected = place.link(code,cold-15,fields)[15:64]
    actual = im.read(cold,49)
    diffs = [i for i in range(49) if actual[i] != expected[i]]
    assert diffs == ([3,9,14,40] if start == 0x4780990 else []), diffs
    for i in diffs:
        assert actual[i]+8 == expected[i]
    assert im.read(cold+49,2) == struct.pack('<Bb',0xeb,resume-cold-51)
    assert im.read(spawn,5) == struct.pack('<Bi',0xe8,0x15d6730-spawn-5)
    blocks.append(dict(start=start,check=check,cold=cold,resume=resume,spawn=spawn,
                       expected=expected.hex(),actual=actual.hex(),diffs=diffs))
    print(hex(start), 'cold 49 bytes, differing offsets', diffs)


def rip(at, opcode, target):
    prefix = bytes.fromhex(opcode)
    assert im.read(at,len(prefix)+4) == prefix+struct.pack('<i',target-at-len(prefix)-4)


assert fdes[callback][0] == 535 and len(body) != 535
assert im.read(callback+17,12) == body[14:26]
assert rel[0x6401498] == 0x469c28
family = im.read(rel[0x6401498],24)
assert im.read(0x64014a0,8) == struct.pack('<Q',24)
assert family in obj.data.values()
fmt = im.read(0x439955,5)
assert fmt == b'\xc0\x01_\xc0\x00' and fmt in obj.data['.rodata.str1.1']
assert (rel[0x64014a8],rel[0x64014c0]) == (0x15d9ca0,0x15d6e00)
assert im.read(0x64014b0,16) == struct.pack('<QQ',168,8)
assert im.read(0x15d2ffb,20) == bytes.fromhex('4c896c2438488d6c242048896c24404c896c2448')
assert im.read(0x15d30c4,15) == bytes.fromhex('4c896c243848896c24404c896c2448')
trace = []
for label, ptr, template, number, launch in [
    (0x15d2fd3,0x45a024,0x15d300f,0x15d3035,0x15d308b),
    (0x15d30a3,0x45a174,0x15d30d3,0x15d30f9,0x15d314b),
]:
    rip(label,'488d05',ptr)
    assert im.read(label+7,14) == bytes.fromhex("488944242048c744242804000000")
    rip(label+21,'488d05',0x6401498)
    rip(template,'488d35',0x439955)
    rip(launch-21,'4c8d05',0x64014a8)
    rip(launch,'e8',0x15d6730)
    assert im.read(number+10,18) == bytes.fromhex("4889442430c68424d000000000bfa8000000")
    assert im.read(number,2) == b'\x48\xb8'
    bits, = struct.unpack('<Q', im.read(number+2,8))
    trace.append(f"{family.decode()}_{im.read(ptr,4).decode()} {bits}")
test = 'work/observer-test'
subprocess.run(command+['--test','-o',test],check=True)
log = subprocess.check_output([test,'--nocapture'],text=True)
print(log.strip())
observed = [s for s in log.splitlines() if s.startswith('tokio_')]
assert observed == trace and observed != trace[::-1] and observed != trace*2
print('closure extents', len(body), fdes[callback][0])
report = dict(target=place.SHA, shim=result, blocks=blocks, trace=trace,
              table=obj.data[table].hex(), bindings=bindings, methods=[pc,callback],
              compiler_closure=body.hex(), target_closure=im.read(callback,535).hex())
(HERE/'results.json').write_text(json.dumps(report,indent=1)+'\n', encoding="utf-8")
(HERE/'placed.hex').write_text(linked.hex()+'\n', encoding="utf-8")
