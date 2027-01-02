"""Compare one hop of section/symbol references from the Staking objects."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from compare import CALLERS, HERE, base, resolve, select, sha


def build(t, label):
    folder = Path('work/epoch4') / label / 'target/release'
    obj, f = select(folder)
    names = defaultdict(list)
    for path in base.objects(folder/'deps','alt_state_decode'):
        unit = base.Obj(path)
        for g in unit.funcs:
            names[g[0]].append((unit,g))
    results = {}
    for a in CALLERS:
        children = {}
        for off,k,s,d in f[2]:
            b = resolve(t,a+off)-4-d
            if k == 9:
                b = t.rel[b]
            if b not in t.fde:
                continue
            if hex(b) in children:
                children[hex(b)]['offsets'].append(off)
                continue
            size = t.fde[b]-b
            dst = t.read(b,size)
            row = children[hex(b)] = dict(offsets=[off],end=hex(t.fde[b]),target_sha256=sha(dst))
            if isinstance(s['st_shndx'],int):
                pairs = [(obj,h) for h in obj.funcs if h[3] == s['st_shndx'] and h[4] == s['st_value']]
            else:
                pairs = names[s.name]
            if not pairs:
                row.update(status='external',symbol=base.demangle([s.name])[0])
                continue
            ((unit,g),) = pairs
            row.update(symbol=base.demangle([g[0]])[0],source_bytes=len(g[1]),source_sha256=sha(g[1]))
            if len(g[1]) != size:
                row.update(status='extent')
                continue
            masks = base.rows_for(g)
            result = base.byte_progress.compare(g[1],dst,masks)
            counts,bad,_ = base.operand_check(t,unit,g,b)
            status = 'raw' if result['raw_equal'] else 'reloc' if result['relocation_qualified'] else 'different'
            row.update(status='operand' if bad else status,operands=dict(counts),bad=bad,
                       fields=[[r['offset'],r['type'],r['addend']] for r in masks],
                       raw=result['raw_equal_bytes'],unmasked=result['non_relocation_bytes'],
                       differences=result['non_relocation_difference_offsets'])
        if not (len(children)==37 and sum(len(r['offsets']) for r in children.values())==106):
            raise AssertionError()
        print(hex(a),Counter(r['status'] for r in children.values()),flush=True)
        results[hex(a)] = children
    return results


if __name__ == '__main__':
    target = base.Target()
    results = build(target,'a')
    if not (results == build(target,'b')):
        raise AssertionError()
    blob = json.dumps(dict(target_sha256=base.SHA,children=results),indent=1,sort_keys=True)+'\n'
    path = HERE/'helpers.json'
    if '--write' in sys.argv:
        path.write_text(blob)
    if not (path.read_text()==blob):
        raise AssertionError()
