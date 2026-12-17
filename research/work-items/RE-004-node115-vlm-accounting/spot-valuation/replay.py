"""Static instruction interpretation only. Run from repository root."""
import contextlib
import io
import runpy
import sys
from pathlib import Path
import hashlib
import struct
import subprocess

assert __debug__
sys.path.insert(0,'tools')
import token_decimal_scaling_115 as dec

here = Path(__file__).resolve().parent
prev = here.parent/'spot-base'
with contextlib.redirect_stdout(io.StringIO()) as log:
    spot = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text()
m = spot['m']
print('spot-base replay matched', m['digest'], m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(subprocess.check_output(cmd.split(),text=True).strip())
src = Path('src/node115-fees')
for f in ['src/spot.rs','tests/spot_valuation.rs','Cargo.lock']:
    print(f,hashlib.sha256((src/f).read_bytes()).hexdigest())
c = m['decode'](0xe9daa8,0x434f790,0x434f901)
m['decode'](0x103d468,0x63efec0,0x63eff7e)
assert spot['c'][0x3bf4e50].op_str == 'ecx, ecx'
assert spot['c'][0x3bf4e52].disp == 16
assert struct.unpack_from('<QQQ',m['b'],0x135c48) == (spot['dex']['rip'](c[0x434f7f3]),8,0x63efec0)
image = dec.cpu.Image(m['b'])
cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_valuation quotient_vectors -- --nocapture'
lines = subprocess.check_output(cmd.split(),text=True).splitlines()
bound = c[0x434f832].operands[1].imm
n = refused = inclusive = rounded = 0
for line in lines:
    if not line.startswith('V '):
        continue
    d,a,p,v = map(int,line.split()[1:])
    case = dict(kind='percent',toks=[(0,0),(0,0),(4,d+4)],tok=2,a=a,b=p,up=0)
    got,_,_ = dec.execute(image,case)
    assert got[0]=='ok' and v == (got[2] if got[1] else -1), (line,got)
    n += 1
    refused += v < 0
    inclusive += a*p//(100*10**d)==bound and v<0
    up,_,_ = dec.execute(image,dict(case,up=1))
    rounded += v != (up[2] if up[1] else -1)
    print(line,*got)
assert n==1200 and inclusive and rounded
print('matches',n,'refused',refused,'inclusive mismatches',inclusive,'round-up mismatches',rounded)
for lo,hi in [(1,0),(0,20),(0,32),(0,255)]:
    result,_,_ = dec.execute(image,dict(case,toks=[(0,0),(0,0),(lo,hi)],a=0,b=1))
    assert result[0]=='panic'
    print(lo,hi,result)
