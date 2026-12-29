"""RE-009 node115 map insertion landing pad and ownership probe."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import sys
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
base = '6c07d18afdf60e6e6976350c6d0d39618ef94352'
before = sys.argv[1:] == ['--before']
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(here.parent/'descriptor-unwind/replay.py'))
r, md, entry = prior['r'], prior['md'], prior['entry']
print('RE-009 storage #115',r['sha'](r['raw']),r['cs'].__version__)
print(r['output']('rustc','-V').strip())
for a in (entry,0x3901200,0x3d5a8d0,0x3d5bb40,0x3932b60,0x3d5b7d0):
    print('FDE',hex(a),*map(hex,r['fde'][a]),r['sha'](r['extent'](a)))
assert r["sha"](r["extent"](entry)) == "2c68ab9058f7bda8bca6d59c1c419afe879d10754ee3ccb8ca7a58ab2c5873dd"
stream,uleb = prior['stream'],prior['uleb']
stream.seek(0)
uleb()
assert stream.read(1)==b'\x01'
size = uleb()
end = stream.tell()+size
rows = []
while stream.tell()<end:
    pos = stream.tell()
    start,length,pad,action = (uleb() for _ in range(4))
    if any(entry+start<=a<entry+start+length for a in (0x3d5f652,0x3d5f679,0x3d5f7a2)):
        rows.append((entry+start,length,entry+pad if pad else 0,action))
        print('LSDA',hex(prior['ls']+2+pos),stream.getvalue()[pos:stream.tell()].hex(),
              *map(hex,rows[-1]))
assert rows == [(0x3d5f32c,834,0,0),(0x3d5f66e,69,0x3d6025d,0),(0x3d5f795,18,0x3d5ffff,0)]
code = {i.address:i for i in md.disasm(r['extent'](entry),entry)}
for a,i in code.items():
    if any(lo<=a<hi for lo,hi in [(0x3d5f619,0x3d5f67f),(0x3d5f795,0x3d5f7a7),
                                   (0x3d5ffff,0x3d6003e),(0x3d6025d,0x3d60327)]):
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
for a,dest in [(0x3d5f652,0x5d39590),(0x3d5f679,0x141ca00),
               (0x3d6002e,0x635de30),(0x3d60281,0x635de30),
               (0x3d602a1,0x635de30),(0x3d602b9,0x635de30)]:
    i = code[a]
    slot = a+i.size+i.operands[0].mem.disp
    assert i.mnemonic=='call' and r['slots'][slot]==dest
    print('RELATIVE',hex(a),hex(slot),hex(dest))
for a,expected in [(0x3d5f7a2,'call 0x3901200'),(0x3d60002,'mov bl, 1'),
                   (0x3d60039,'jmp 0x3d60262'),(0x3d60292,'or bl, al'),
                   (0x3d60294,'jne 0x3d602a7'),(0x3d602c4,'call 0x3d5a8d0'),
                   (0x3d602ce,'call 0x3d5bb40'),(0x3d602de,'call 0x3932b60'),
                   (0x3d60308,'call 0x3d5b7d0')]:
    ins = code[a]
    assert ins.mnemonic+' '+ins.op_str==expected
    bad = bytearray(ins.bytes)
    bad[-1] ^= 1
    changed = next(md.disasm(bad,a),None)
    assert changed is None or changed.mnemonic+' '+changed.op_str!=expected
    print('rejected',hex(a),bad.hex())
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    src = Path('src/node115-owned-db-open')
    for f in src.glob('*.rs'):
        data = sp.check_output(['git','show',f'{base}:{f}']) if before else f.read_bytes()
        (tmp/f.name).write_bytes(data)
    family = tmp/'family.rs'
    print('source',r['sha'](family.read_bytes()))
    point = 'tree.insert(descriptor.name.clone(), handle);'
    body = family.read_text(encoding="utf-8")
    assert body.count(point)==1
    family.write_text(body.replace(point,'if handle == usize::MAX { panic!("insert"); } '+point), encoding="utf-8")
    for opt in (0,3):
        lib,exe = tmp/'libdb.rlib',tmp/'probe'
        cmd = ['rustc','--edition=2021','-C',f'opt-level={opt}','-C','panic=unwind']
        sp.run(cmd+['--crate-name','db','--crate-type=lib',tmp/'lib.rs','-o',lib],check=True)
        sp.run(cmd+[here/'probe.rs','--extern',f'db={lib}','-o',exe],check=True)
        result = sp.check_output([exe],text=True)
        print('opt',opt,result.strip())
        assert result.strip().endswith('mismatches '+('192' if before else '0'))
