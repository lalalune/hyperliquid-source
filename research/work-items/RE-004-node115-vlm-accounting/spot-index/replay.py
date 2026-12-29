"""Static hash interpretation and mask-based projection of both #115 probes."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import sys

assert __debug__
prev = Path(__file__).resolve().parent.parent/'spot-routes'
with contextlib.redirect_stdout(io.StringIO()) as log:
    route = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
m = route['m']
print('spot-routes replay matched', m['digest'], m['cs'].__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
for f in ['src/node115-fees/src/spot_index.rs', 'src/node115-fees/src/spot_index/tests.rs',
          'src/node115-u64-key-hash/lib.rs', 'src/node115-fees/Cargo.lock']:
    print(f, hashlib.sha256(Path(f).read_bytes()).hexdigest())
sys.path.insert(0, 'research/work-items/RE-014-u64-key-hash-115')
import native

decode = m['decode']
caller = decode(0xe4f88c, 0x3bf61d0, 0x3bf6514)
frame = 0xca6ed8
decode(frame+0x2530cc, 0x47172c0, 0x4717433)
probes = [decode(frame+off, va, va+244)
          for off, va in [(0x1c74a4, 0x3ed2180), (0x1c769c, 0x3ed2b10)]]
for i, pc in enumerate([0x3bf6232, 0x3bf62bf, 0x3bf6347]):
    assert caller[pc].operands[0].imm == native.START
    assert caller[pc+16].operands[0].imm == min(probes[int(i==2)])
for code in probes:
    va = min(code)
    assert code[va+0x72].mnemonic == 'jae'
    assert code[va+0x4c].mnemonic == 'pmovmskb'
    assert code[va+0x7f].disp == (112 if va == 0x3ed2b10 else 8)
assert probes[1][0x3ed2b89].operands[2].imm == 120

def predict(seed, hashes, mode, wrong=False):
    for i, h in enumerate(hashes):
        step = (seed+i)%4
        offset = (h+8*step*(step+1))%64
        ctrl = [254]*64
        ctrl[offset] = 255
        ctrl[(offset+1)%64] = ctrl[(offset+15)%64] = h >> 57
        slots = [0]*64
        slots[(offset+15)%64] = 0 if mode == i+1 else 2 if mode == i+4 else 1
        pos = h%64
        stride = 0
        for _ in range(4):
            group = (ctrl*2)[pos:pos+16]
            if wrong and 255 in group:
                return 1, 1
            mask = sum((x == h >> 57) << j for j,x in enumerate(group))
            while mask:
                lane = (mask & -mask).bit_length()-1
                index = slots[(pos+lane)%64]
                if index >= 2:
                    return 2, 0
                if index == 1:
                    break
                mask &= mask-1
            if mask:
                break
            if 255 in group:
                return 1, 1
            stride += 16
            pos = (pos+stride)%64
        else:
            raise AssertionError
    return 0, 0

im = native.Image()
cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --lib spot_index::tests::chain -- --nocapture'
seen = set()
bad = 0
for line in subprocess.check_output(cmd.split(), text=True).splitlines():
    if not line.startswith('I '):
        continue
    seed, mode, *rest = map(int,line.split()[1:])
    hashes = [native.evaluate(im,(seed+i, seed*123456789123456789 % 2**64, key))[0]
              for i,key in enumerate([1,9,17])]
    expected = predict(seed, hashes, mode)
    assert rest == hashes+list(expected)
    bad += predict(seed, hashes, mode, True) != expected
    print(line, *expected)
    seen.add((seed,mode))
im.close()
assert len(seen) == 448 and bad == 256
print('matches',len(seen),'empty-before-candidates mismatches',bad)
