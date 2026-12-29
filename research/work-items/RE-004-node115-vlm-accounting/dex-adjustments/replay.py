"""RE-004 static comparison. Run from repository root with assertions enabled."""
import contextlib
import hashlib
import io
import json
import math
from pathlib import Path
import runpy
import struct
import subprocess

assert __debug__
root = Path(__file__).resolve().parent.parent
prev = root/'mapped-tag-four'
with contextlib.redirect_stdout(io.StringIO()) as out:
    prior = runpy.run_path(str(prev/'replay.py'))
assert out.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
m = prior['middle']
b = m['b']
print('mapped-tag-four replay matched', m['digest'], m['cs'].__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
for name in ['src/solvency.rs', 'tests/dex_gate.rs', 'Cargo.lock']:
    print(name, hashlib.sha256((Path('src/node115-fees')/name).read_bytes()).hexdigest())
for start, end in [(0x560f1fd, 0x560f4cd), (0x560f85e, 0x560f890)]:
    m['window'](0xf87298, 0x560eb10, 0x560f890, start, end)
c = m['lookup']


def rip(i):
    return i.address+i.size+i.disp


def edge(addr, offset, dest):
    raw = b[offset:offset+24]
    assert struct.unpack('<QQQ', raw) == (rip(c[addr]), 8, dest)
    print(hex(addr), hex(offset), raw.hex(), hex(dest))


edge(0x560f238, 0x14d858, 0x3bf4cb0)
edge(0x560f2de, 0x14adb0, 0x3beb980)
assert [c[a].disp for a in [0x560f200,0x560f259,0x560f26a,0x560f2e7,0x560f2ee,0x560f4c0]] == [0x790,0x7d0,0x7c8,0x70,0x4e0,0x798]
assert [c[a].mnemonic for a in [0x560f241,0x560f2e7,0x560f2ee,0x560f31c,0x560f34c,0x560f373,0x560f3c6,0x560f469]] == ['js','cvtsi2sd','mulsd','jg','cvttsd2si','je','jo','cmovo']
assert c[0x560f3cf].operands[1].imm == c[0x560f47c].operands[1].imm == 0x510
bounds = []
for a in [0x560f31e,0x560f330,0x560f342]:
    addr = rip(c[a])
    bounds.append(struct.unpack_from('<d', b, addr)[0])
    print(hex(addr), b[addr:addr+8].hex(), bounds[-1])
lo, hi, last = bounds
assert bounds == [-(2**63), 2**63, 2**63-1024]
cap = c[0x560f37f].operands[1].imm
assert cap == c[0x560f3b6].operands[1].imm == -c[0x560f39d].operands[1].imm


def convert(a, bits, limit):
    x = float(a)*struct.unpack('<d', struct.pack('<Q', bits))[0]
    if not math.isfinite(x):
        x = 0
    x = min(hi, max(lo, x))
    v = int(hi)-1 if x > last else int(x)
    if v == lo:
        return 'Err(MinimumAdjustment)'
    return f'Ok({max(-limit, min(v, limit))})'


cmd = 'cargo test -q --locked --offline --manifest-path src/node115-fees/Cargo.toml --test dex_gate vectors -- --nocapture'
logs = subprocess.check_output(cmd.split(), text=True).splitlines()
vectors = [line.split() for line in logs if line.startswith('dex ')]
sums = [line.split() for line in logs if line.startswith('sum ')]
assert len(vectors) == 150 and len(sums) == 8
for _, a, bits, result in vectors:
    assert convert(int(a), int(bits), cap) == result
    print(a, bits, result)
for _, n, sign, result, reports in sums:
    total = count = 0
    for term in [int(sign)*cap]*int(n)+[-int(sign)*cap]:
        exact = total + term
        total = max(int(lo), min(int(hi)-1, exact))
        count += total != exact
    assert (total, count) == (int(result), int(reports))
    print(n, sign, total, count)
wrong = sum(convert(int(a), int(bits), cap-1) != r for _, a, bits, r in vectors)
assert wrong
print(json.dumps(dict(products_matched=150, products=150, folds_matched=8, folds=8, corrupted_cap_mismatches=wrong)))
