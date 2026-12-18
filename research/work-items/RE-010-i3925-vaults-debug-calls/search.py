"""Check p12's three promoted VaultRelationship FDEs against one fresh build."""
import json
from pathlib import Path
import runpy
import sys

packet = runpy.run_path('research/work-items/RE-002-i3929-p12-trading-state-rematch/rebuild.py')
packet['mine']()
ts = packet['ts']
image = ts.base.Image(ts.base.NODE.read_bytes())
registered = json.loads((ts.HERE/'comparison.json').read_bytes())['records']
taken = ts.occupied()
blocked = [r['start'] for r in registered if not ts.free(taken,r['start'],r['end'])]
print('blocked',list(map(hex,blocked)))
# The Parent comparison in p01 remains occupied from the p12 search's perspective.
assert not ts.free(taken,0x2868d80,0x2868fdf)

build = Path(sys.argv[1])/'x86_64-unknown-linux-gnu/release/deps'
shared,funcs = {},[]
for path in sorted(build.glob('*.o')):
    with path.open('rb') as src:
        if src.read(4)!=b'\x7fELF':
            continue
    found,data = ts.base.read_object(path)
    shared.update(data)
    funcs.extend((name,b,fields) for name,b,fields in found
                 if len(b)==1520 and 'VaultRelationship' in name)

selected = []
for name,body,fields in funcs:
    resolved = []
    for field,ref in fields:
        if ref[0]=='symbol' and field['kind']==ts.base.PC32:
            ref = shared.get(ref[1],ref)
        resolved.append((field,ref))
    selected.append((name,body,resolved))
print('objects',len(selected))
accepted,names = ts.search(image,selected)
print('accepted',list(map(hex,accepted)))
for r in registered:
    start = r['start']
    if start in accepted:
        assert ts.digest(accepted[start][0][1])==r['source_body_sha256']
        assert ts.base.short(accepted[start][0][0])==r['symbol']
        assert names[start]==r['types']
assert set(accepted)=={0x28bb8a0,0x44a8150,0x4d800c0} and not blocked
