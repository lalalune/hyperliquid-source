"""#115 RE-009 plain and named native errors. No native code executed."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(here.parent/'retained-options/replay.py'))
cs, sha = r['cs'], r['sha']
print('RE-009 storage #115',sha(r['raw']),cs.__version__)
print(r['output']('rustc','-V').strip())
entry = 0x3d5ed10
for a in (entry,0x5d33cb0,0x5d39590,0x141ca00):
    print('FDE',hex(a),*map(hex,r['fde'][a]),sha(r['extent'](a)))
assert sha(r['extent'](0x141ca00)) == '78d424ddd336f24cf3baac2c2f00199b8109d70ce638e25f8bc528f0dc2a4c85'
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
ranges = [(0x3d5f2a8,0x3d5f321),(0x3d5f619,0x3d5f6a6),(0x3d5f84f,0x3d5f857),
          (0x3d5f9aa,0x3d5f9e2),(0x3d5fba9,0x3d5fc1a),(0x3d5fda1,0x3d5fdd4)]
code = {i.address:i for i in md.disasm(r['extent'](entry),entry)}
for a,i in code.items():
    if any(x<=a<y for x,y in ranges):
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
imports = {0x64df698:'strlen',0x64df508:'memcpy',0x64e20d8:'free'}
for slot,name in imports.items():
    row, = [x for x in r['output']('readelf','-Wr',r['node']).splitlines()
            if x.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_GLOB_DAT' in row and ' '+name+'@GLIBC' in row
    print(row)
calls = {0x3d5f2c3:0x5d33cb0,0x3d5f652:0x5d39590,0x3d5f2d6:'strlen',0x3d5f668:'strlen',
         0x3d5f2ea:0x141ca00,0x3d5f679:0x141ca00,0x3d5fbb2:0x6355830,0x3d5f9b6:0x6355830,
         0x3d5fbcd:'memcpy',0x3d5f9d1:'memcpy',0x3d5fdb0:'free',0x3d5fbec:'free'}
def resolve(i):
    assert i.mnemonic=='call' and i.operands[0].mem.base==cs.x86.X86_REG_RIP
    slot = i.address+i.size+i.operands[0].mem.disp
    return imports.get(slot,r['slots'].get(slot))
for a,dest in calls.items():
    i = code[a]
    assert resolve(i)==dest
    bad = bytearray(i.bytes)
    bad[-1] ^= 1
    assert resolve(next(md.disasm(bad,a)))!=dest
    print('edge',hex(a),dest,'rejected',bad.hex())
for a,op in [(0x3d5f2d1,'je 0x3d5f331'),(0x3d5f663,'je 0x3d5f6b8'),
             (0x3d5f312,'jne 0x3d5fdad'),(0x3d5f697,'jne 0x3d5f84f'),
             (0x3d5fba9,'je 0x3d5fda1'),(0x3d5f9aa,'je 0x3d5fbde')]:
    assert code[a].mnemonic+' '+code[a].op_str==op

cases = [bytes((a,b,0,255,0)) for a in range(256) for b in range(256)]
cases += [bytes.fromhex(x) for x in ('e282ac0000','eda0800000','f09f998200','f490808000',
                                     'f48fbfbf00','f09f994100','e080800000','e282000000')]
data = b''.join(cases)
expected = bytearray()
for case in cases:
    msg = case.split(b'\0')[0].decode('utf8','replace').encode()
    expected.extend((bytes([len(msg)])+msg)*2)
print('input',sha(data),'oracle',sha(expected))
with tempfile.TemporaryDirectory() as t:
    lib = Path(t)/'libdb.rlib'
    exe = Path(t)/'probe'
    for opt in (0,3):
        cmd = ['rustc','--edition=2021','-C',f'opt-level={opt}']
        sp.run(cmd+['--crate-name','db','--crate-type=lib','src/node115-owned-db-open/lib.rs','-o',lib],check=True)
        sp.run(cmd+[here/'probe.rs','--extern',f'db={lib}','-o',exe],check=True)
        result = sp.check_output([exe],input=data)
        assert result==expected
        print('opt',opt,'plain+named',len(cases)*2,'matched',sha(result))
