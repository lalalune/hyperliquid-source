"""RE-004 #3913. Static ELF decoding and comparison to independent Rust."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess

assert __debug__
prev = Path(__file__).resolve().parent.parent/'dex-adjustments'
with contextlib.redirect_stdout(io.StringIO()) as out:
    dex = runpy.run_path(str(prev/'replay.py'))
assert out.getvalue() == (prev/'offline.log').read_text()
m = dex['m']
print('dex-adjustments replay matched', m['digest'], m['cs'].__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
for file in ['src/vlm.rs','src/vlm/table_fold.rs','tests/spot_base.rs','Cargo.lock']:
    print(file,hashlib.sha256((Path('src/node115-fees')/file).read_bytes()).hexdigest())
c = m['decode'](0xe4f7b0, 0x3bf4cb0, 0x3bf4f9f)
lookup = m['decode'](0xef9da0, 0x4716cc0, 0x4716d8d)
assert dex['c'][0x560f20d].disp + c[0x3bf4cc4].operands[1].imm == 0x3f0
assert c[0x3bf4ccb].operands[0].imm == min(lookup)
assert dex['rip'](c[0x3bf4ce1]) == 0x64fd958
assert [lookup[a].disp for a in [0x4716ce6,0x4716cf6]] == [88,104]
assert lookup[0x4716d63].operands[2].imm == 112
for address, offset, dest in [(0x3bf4db2,0x14d0a8,0x3bf61d0),(0x3bf4e56,0x14bb78,0x434f790)]:
    raw = m['b'][offset:offset+24]
    assert struct.unpack('<QQQ',raw) == (dex['rip'](c[address]),8,dest)
    print(hex(address),hex(offset),raw.hex(),hex(dest))
assert [c[a].disp for a in [0x3bf4d19,0x3bf4d22,0x3bf4d50,0x3bf4df5,0x3bf4dfe]] == [24,16,8,32,8]
assert [c[a].mnemonic for a in [0x3bf4cf5,0x3bf4d2b,0x3bf4d3e,0x3bf4e41,0x3bf4e61,0x3bf4e71,0x3bf4ee1]] == ['jno','cmovae','ja','je','jne','jae','jb']
assert c[0x3bf4e15].operands[0].imm == 0x37c4880
assert c[0x3bf4e77].operands[2].imm == 344
assert c[0x3bf4e82].operands[1].imm == 4
token = c[0x3bf4e92].operands[1].imm.to_bytes(4,'little')
cap = c[0x3bf4e9a].operands[1].imm
magic = c[0x3bf4ec7].operands[1].imm
assert c[0x3bf4ec0].operands[1].imm == c[0x3bf4ed7].operands[1].imm == 2
error = magic*25 - (1<<66)
assert 0 <= error*(2**62-1) < 2**66
print(token,cap,magic,error)


def model(amount,head,n,exempt):
    start = head - 7 if head >= 7 else head
    end = start+n
    first = list(range(start,min(end,7)))
    second = list(range(end-7))
    events = '-'
    total = carries = 0
    for k in first+second:
        if k == 0:
            v = ((amount >> 2)*magic >> 64) >> 2
        else:
            events += str(k)
            if k == 5:
                continue
            v = 0 if k == 6 else amount
            if k != 1:
                events += 'm'
                name = {2:b'HYPE',3:b'HYPE!',4:b'hype',6:b''}[k]
                if len(name) != 4 or name[:4] != exempt:
                    v = min(cap,v)
        total += v
        if total >= 1<<64:
            total = (1<<64)-1
            carries += 1
    return total,carries,events


cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_base vectors -- --nocapture'
lines = subprocess.check_output(cmd.split(),text=True).splitlines()
seen = set()
wrong = 0
for line in lines:
    if not line.startswith('spot '):
        continue
    _, amount, head, n, total, carries, events = line.split()
    key = int(amount),int(head),int(n)
    seen.add(key)
    actual = int(total),int(carries),events
    assert model(*key,token) == actual, line
    wrong += model(*key,b'HYPX') != actual
    print(line)
assert len(seen) == 1008 and wrong > 0
print(json.dumps(dict(traces=1008,matched=len(seen),corrupt_token_mismatches=wrong), sort_keys=True))
