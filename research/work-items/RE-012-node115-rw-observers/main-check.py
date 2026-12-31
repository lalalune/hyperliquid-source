"""Run RE-012-node115-rw-observers/proof.py without its two 12-unit minute-counter lines; compare with records.json."""
import json, sys, types
from pathlib import Path
p = Path('research/work-items/RE-012-node115-rw-observers').resolve()
src = (p/'proof.py').read_text()
drop = ["    require(alt['comparison'] is None and alt['source_size'] == 671, '12-unit counter')\n",
        "    prior.child(minute, 523, '5Reset5apply')\n"]
for line in drop:
    assert src.count(line) == 1, line
    src = src.replace(line, "    print('counter variant:', alt['source_size'], alt['comparison'] is None)\n" if 'require' in line else '')
mod = types.ModuleType('proof'); mod.__file__ = str(p/'proof.py')
sys.path.insert(0, str(p))
exec(compile(src.replace("if __name__ == '__main__':", "if False:"), str(p/'proof.py'), 'exec'), mod.__dict__)
d = Path(sys.argv[1]).resolve(); pas = sys.argv[2]
result, raw = mod.run(d/f'exact-{pas}', d/f'layout-{pas}', d/f'read-{pas}', d/f'negative-{pas}')
result = json.loads(json.dumps(result, sort_keys=True))
want = json.loads((p/'records.json').read_text())
for k in sorted(set(result) | set(want)):
    if k == 'variants': continue
    print(k, 'equal' if result.get(k) == want.get(k) else 'DIFFERENT')
for i, (a, b) in enumerate(zip(result['variants'], want['variants'])):
    print('variant', i, 'equal' if a == b else 'DIFFERENT', a.get('source_size'), b.get('source_size'))
print('rebuilt.hex', 'equal' if raw == (p/'rebuilt.hex').read_text() else 'DIFFERENT')
def walk(a, b, path=''):
    if type(a) != type(b): print('  ', path, repr(a)[:120], '!=', repr(b)[:120]); return
    if isinstance(a, dict):
        for k in sorted(set(a)|set(b)): walk(a.get(k), b.get(k), path+'.'+str(k))
    elif isinstance(a, list):
        if len(a) != len(b): print('  ', path, 'len', len(a), len(b))
        for i,(x,y) in enumerate(zip(a,b)): walk(x,y,path+f'[{i}]')
    elif a != b: print('  ', path, repr(a)[:120], '!=', repr(b)[:120])
for k in ('callers', 'records', 'supporting'):
    walk(result[k], want[k], k)
lines = raw.splitlines(); wl = (p/'rebuilt.hex').read_text().splitlines()
print('hex lines', len(lines), len(wl), [i for i,(x,y) in enumerate(zip(lines, wl)) if x != y])
