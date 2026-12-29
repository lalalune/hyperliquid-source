"""Join the independent RE-011 vectors to the #115 fee route and quotient."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess as sp
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
prev = here.parent/'spot-index'
with contextlib.redirect_stdout(io.StringIO()) as log:
    indexed = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
m = indexed['m']
print('spot-index replay matched', m['digest'], m['cs'].__version__)
sha = lambda b: hashlib.sha256(b).hexdigest()
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(), text=True).strip())
for f in [here/'probe.rs', Path('src/node115-fees/src/spot_books.rs'),
          Path('src/node115-fees/tests/spot_books.rs'),Path('src/node115-fees/Cargo.lock')]:
    print(f.name,sha(f.read_bytes()))
b = m['b']
for slot, dest in [(0x64e4e90,0x3c11570),(0x64e9558,0x38d2790),(0x64e9600,0x3c059f0),
                   (0x64e9620,0x3c4a9b0),(0x64e4ee8,0x3c06980)]:
    row = struct.pack('<QQQ',slot,8,dest)
    assert b.count(row) == 1
    print('RELA',hex(b.index(row)),row.hex(),hex(slot),hex(dest))
for off, start, end in [(0x59c380,0x3c11570,0x3c118d7),(0x5779dc,0x38d2790,0x38d2878),
                         (0x1ad534,0x3c4a9b0,0x3c4ac15),(0x1a95a8,0x3c059f0,0x3c05be3),
                         (0x2503e8,0x46deb90,0x46decad),(0x1a9634,0x3c06980,0x3c06b46),
                         (0x5c7ed0,0x3dd6950,0x3dd6f59),(0x603a90,0x452aec0,0x452b014)]:
    m['decode'](0xca6ed8+off,start,end)

def cases():
    for name in ['spot-paired-price','spot-book-median']:
        path = here.parents[1]/'RE-011-i3918-precompile-routing'/name/'vectors.py'
        out = sp.check_output(['python3',path])
        print(name,sha(path.read_bytes()),sha(out))
        for line in out.splitlines():
            *fields,price = map(int,line.split())
            if len(fields)==3:
                fields=[2,*fields,0,0,0]
            q = 199*price//100
            yield fields,(price,-2 if price==0 else q if q<(2**64-1)//100 else -1)

inputs, expected = zip(*cases())
assert len(inputs)==52768
data = ''.join(' '.join(map(str,row))+'\n' for row in inputs).encode()
print('input',sha(data))
with tempfile.TemporaryDirectory() as tmp:
    for release in [False,True]:
        args='cargo build -q --offline --locked --manifest-path src/node115-fees/Cargo.toml'.split()
        if release:
            args.append('--release')
        sp.run(args+['--target-dir',tmp],check=True)
        lib = Path(tmp)/('release' if release else 'debug')
        exe = Path(tmp)/'probe'
        sp.run(['rustc','--edition=2024',here/'probe.rs','-L',f'dependency={lib}/deps',
                '--extern',f'node115_fees={lib}/libnode115_fees.rlib','-o',exe],check=True)
        raw = sp.check_output([exe],input=data)
        actual = [tuple(map(int,row.split())) for row in raw.splitlines()]
        for i,(a,e) in enumerate(zip(actual,expected,strict=True)):
            assert a==e,(i,inputs[i],a,e)
        print('release',release,'matches',len(actual),sha(raw))
        for i in [0,1,1249,9999,10000,19999,20000,52767]:
            print(i,*inputs[i],*expected[i],*actual[i])
swaps = sum(expected[i]!=expected[i+10000] for i in range(10000))
assert swaps
print('reversed member order mismatches per 10000',swaps)
