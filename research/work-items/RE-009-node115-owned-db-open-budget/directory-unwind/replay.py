"""RE-009 #115 directory setup, formatting and payload drop unwind."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import sys
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
before = sys.argv[1:] == ['--before']
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(here.parent / 'descriptor-unwind/replay.py'))
r, md, entry = prior['r'], prior['md'], prior['entry']
print('RE-009 node115', r['sha'](r['raw']), 'capstone', r['cs'].__version__)
print(sp.check_output(['rustc','-V'], text=True).strip())
body = r['extent'](entry)
print('FDE', hex(entry), *map(hex,r['fde'][entry]), r['sha'](body))
code = {i.address:i for i in md.disasm(body,entry)}
for a,i in code.items():
    if (0x3d5eee3 <= a < 0x3d5ef5e or 0x3d6003e <= a < 0x3d60058
            or 0x3d600ac <= a < 0x3d600b9 or 0x3d602e3 <= a < 0x3d60327):
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)

stream, uleb = prior['stream'], prior['uleb']
stream.seek(0)
uleb()
assert stream.read(1) == b'\x01'
size = uleb()
end = stream.tell()+size
rows = []
while stream.tell()<end:
    pos = stream.tell()
    start,length,pad,action = (uleb() for _ in range(4))
    if any(entry+start<=a<entry+start+length for a in (0x3d5eef6,0x3d5ef31,0x3d5ef59)):
        rows.append((entry+start,length,entry+pad,action))
        print('LSDA',hex(prior['ls']+2+pos),stream.getvalue()[pos:stream.tell()].hex(),rows[-1])
assert rows == [(0x3d5eee6,22,0x3d600ac,0),(0x3d5ef20,23,0x3d6003e,0),
                (0x3d5ef54,10,0x3d600ac,0)]
ops = {
    0x3d5eee3:'mov r13b, 1', 0x3d5ef59:'call 0x3d57fc0',
    0x3d60046:'call 0x3d57fc0', 0x3d60050:'mov r13b, 1',
    0x3d60053:'jmp 0x3d602e3', 0x3d600b4:'jmp 0x3d602e3',
    0x3d602e3:'mov byte ptr [r12], 0', 0x3d60308:'call 0x3d5b7d0',
    0x3d6030d:'test r13b, r13b', 0x3d60310:'je 0x3d6031f',
    0x3d6031a:'call 0x3d5bb40', 0x3d60322:'call 0x63f0a50',
}
for a,dest in [(0x3d5eef6,0x5c8f4c0),(0x3d5ef31,0x141e3a0),(0x3d602fa,0x635de30)]:
    i = code[a]
    slot = a+i.size+i.operands[0].mem.disp
    assert i.mnemonic=='call' and r['slots'][slot]==dest
    print('RELATIVE', hex(a),hex(slot),hex(dest))
for a,op in ops.items():
    i = code[a]
    assert i.mnemonic+' '+i.op_str == op
    b = bytearray(i.bytes)
    b[-1] ^= 1
    bad = next(md.disasm(b,a),None)
    assert bad is None or bad.mnemonic+' '+bad.op_str != op
    print('rejected',hex(a),b.hex())

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    src = Path('src/node115-owned-db-open')
    lib = tmp/'libdb.rlib'
    exe = tmp/'probe'
    if before:
        base = '3453be2c6868b409420a498191b2f28b48ab9f51'
        for f in sorted(src.glob('*.rs')):
            (tmp/f.name).write_bytes(sp.check_output(['git','show',f'{base}:{f}']))
        src = tmp
    print('family.rs', r['sha']((src/'family.rs').read_bytes()))
    for opt in [0,3]:
        cmd = ['rustc','--edition=2021','-C',f'opt-level={opt}','-C','panic=unwind']
        sp.run(cmd+['--crate-name','db','--crate-type=lib',src/'lib.rs','-o',lib],check=True)
        flags = ['--cfg','before','-Aunused','-Adead_code'] if before else []
        sp.run(cmd+flags+[here/'probe.rs','--extern',f'db={lib}','-o',exe],check=True)
        print('opt',opt,sp.check_output([exe],text=True).strip())
