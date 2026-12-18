"""Check independent Rust builds for the ten direct helper mismatches."""
import json
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
v = runpy.run_path(str(here/'check.py'))['v']
target = v.load_target()
doc = json.loads((here/'records.json').read_bytes())
assert doc['target_sha256']==v.TARGET_SHA256
print(v.TARGET_SHA256)
gaps = {int(a,16):h for row in doc['records'] for a,h in row['helpers'].items()
        if h['unmasked_diffs']!=[]}
offsets = {0x25e7670:2542, 0x25e7940:3255, 0x25e8750:6364,
           0x3d4f6d0:15787, 0x3d50270:16791, 0x41c6110:23567,
           0x57ce100:26564, 0x57ceba0:27299, 0x57cf860:30522}
assert set(gaps)==set(offsets)|{0x226f130}
linked = (here.parent/'RE-002-node115-rmp-encode-link/linked-code.bin').read_bytes()
for a,pos in offsets.items():
    h = gaps[a]
    n = h['target_size']
    body = linked[pos:pos+n]
    assert v.sha(body)==h['target_sha256'] and body==v.va_bytes(target,a,n)
    print('rmp',hex(a),pos,n,'raw',v.sha(body))
dex = here.parent/'RE-007-node115-dex-registry-identity-batch-5'
r = json.loads((dex/'records.json').read_bytes())['records'][15]
a = r['start']
assert a==0x226f130 and r['end']==a+172
pos = r['source_offset']
body = (dex/'bodies.bin').read_bytes()[pos:pos+172]
native = v.va_bytes(target,a,172)
assert v.sha(body)==r['source_body_sha256'] and v.sha(native)==gaps[a]['target_sha256']
slots = [x['offset'] for x in r['relocations']]
mask = {p+i for p in slots for i in range(4)}
diffs = [i for i in range(172) if native[i]!=body[i]]
assert set(diffs)<=mask and diffs
print('time',hex(a),pos,172,'unmasked',172-len(mask),'slots',slots,'raw differences',diffs)
