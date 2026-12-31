"""seal.py HITS: write objects.json and compiled.bin of this packet from the merged captures of place.py."""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as V
hits = json.load(open(sys.argv[1])); LIST = json.load(open(HERE/'wanted.json')); users, info = LIST['wanted'], LIST['functions']
want = sorted(int(t, 16) for t in users)
_, taken = V.registry()
def free(a, b):
    """Parts of a..b that no other registered data window covers."""
    out = []
    for lo, hi, _ in taken:
        if hi <= a or lo >= b: continue
        if lo > a: out.append((a, lo))
        a = max(a, hi)
    return out + ([(a, b)] if a < b else [])
objs, owners = {}, {}
for va, ms in sorted(hits.items()):
    for m in sorted(ms, key=lambda m: m['differ']):
        for r in m['refs']:
            if not (r['equal'] and r['plain']): continue
            k = (r['start'], r['size'])
            if not any(k[0] <= t < k[0]+k[1] and free(t, t+1) for t in want): continue
            o = objs.setdefault(k, dict(r, users={}, first=va))
            if o['compiled'] != r['compiled'] or (r['cells'] and va != o['first']): continue
            w = owners.setdefault(va, m)
            if w is m or [r['offset'], 2, r['addend']] in w['fields']: o['users'].setdefault((va, r['offset']), [va, r['offset'], r['addend'], r['inner']])
keep = sorted(objs); out, raw, last = [], bytearray(), 0
for a, n in keep:
    if any((x, y) != (a, n) and x <= a and a+n <= x+y for x, y in keep): continue
    o = objs[a, n]; parts = [(lo-a, hi-a) for lo, hi in free(max(a, last), a+n) if any(lo <= t < hi for t in want)]
    if not parts: continue
    last = a+parts[-1][1]
    comps = [(info[u][1], info[u][2]) for u, _ in o['users']]
    comp, dep = next((c for c in comps if c == ('action-wire', None)), comps[0])
    allc = sorted({info[u][1]+('/'+info[u][2] if info[u][2] else '') for t in users if a <= int(t, 16) < a+n for u in users[t]})
    first = next(iter(o['users']))[0]; m = owners[first]
    text = bytes.fromhex(o['compiled'])
    what = 'jump table' if o['cells'] else 'fmt template or string' if o['kind'] == 'string' else 'constant' if o['kind'].startswith('cst') else 'literal'
    row = dict(start=hex(a), size=n, input='.rodata.'+('str1.1' if o['kind'] == 'string' else o['kind']) if o['kind'] != 'section' else '.rodata section of its own', kind=o['kind'], align=o['align'],
               label=f'{what} of {first}'+(f' and {len({u for u, _ in o["users"]})-1} more' if len({u for u, _ in o['users']}) > 1 else ''),
               component=comp, windows=parts, cells=o['cells'], users=[o['users'][k] for k in sorted(o['users'])], referencing_components=allc)
    if dep: row['dependency'] = dep
    out.append(row); raw += text
used = {u[0] for o in out for u in o['users']}
doc = dict(target_sha256=V.SHA, owners={va: {k: owners[va][k] for k in ('size', 'symbol', 'object', 'step', 'checked', 'differ', 'masked_sha256', 'fields')} for va in sorted(used)}, objects=out)
s = json.dumps({**doc, 'owners': 0, 'objects': 0}, sort_keys=True)[1:].split('"owners"')[0]
(HERE/'objects.json').write_text('{'+s+'"owners": {\n'+',\n'.join(json.dumps(k, sort_keys=True)+': '+json.dumps(v, separators=(',', ':'), sort_keys=True) for k, v in doc['owners'].items())+'\n},\n"objects": [\n'+',\n'.join(json.dumps(o, sort_keys=True) for o in out)+'\n]}\n')
(HERE/'compiled.bin').write_bytes(raw)
done = {t for t in want if any(int(o['start'], 16)+lo <= t < int(o['start'], 16)+hi for o in out for lo, hi in o['windows'])}
print(len(out), 'objects', len(raw), 'bytes', len(done), 'wanted addresses')
