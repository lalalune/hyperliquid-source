"""Caller- and data-backed function inventory of bridge in node #115 (issue #3917).

Adapted from RE-004-node115-fees-function-inventory (same rules, ME = bridge, seed set M from the owners table).

The captured binary is read as data and never run. Rules are in README.md.
Usage: python3 inventory.py [--write]   (prints the summary; --write also rewrites inventory.tsv and summary.json)
"""
import collections, gzip, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
sys.path.insert(0, str(OWNERS))
import decode  # noqa: E402
from features import Features  # noqa: E402

ME = 'bridge'
SYSROOT = ('/rustc/',)
LOWER = {'foundation', 'serialization', 'constants'}


SEED_RULES = ("own-type", "own-location")


def mapped_seeds():
    """Functions that RE-001-node115-function-owners proves to be bridge code from the binary itself: class proved,
    owner component:bridge, by the function's own serde type name (own-type) or its own panic Location (own-location)."""
    for va, o in owners().items():
        if o["class"] == "proved" and o["owner"] == "component:bridge" and o["rule"] in SEED_RULES:
            yield va, o["rule"]


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    windows = list(index['windows'])
    for shard in index['shards']:
        windows += json.loads((ROOT / shard).read_text())['windows']
    return {w['start']: w for w in windows if w['target'] == 'node115'}


def owners():
    rows = gzip.open(OWNERS / 'owners.tsv.gz', 'rt').read().splitlines()
    head = rows[0].split('\t')
    return {int(r.split('\t')[0], 16): dict(zip(head, r.split('\t'))) for r in rows[1:]}


def F_and_callers():
    """Decoded functions and every caller of each: direct calls, address-taken references, vtables that hold it, and
    calls or loads through a .got slot whose R_X86_64_RELATIVE addend is the function (ThinLTO GOT calls)."""
    image = decode.Image()
    F = Features(image, decode.load())
    got_base, _, got_size, _ = image.sections['.got']
    got_callers = collections.defaultdict(set)
    for f in F.functions:
        for _, kind, to in f[5]:
            if kind in ('branch', 'mem') and got_base <= to < got_base + got_size:
                callee = image.relative.get(to)
                if callee in F.by and callee != f[0]:
                    got_callers[callee].add(f[0])
    F.got_callers = got_callers
    F.image_relative = image.relative
    at = {v[0] for v in F.vtables}
    vt_refs = collections.defaultdict(set)
    for f in F.functions:
        for _, kind, to in f[5]:
            if to in at:
                vt_refs[to].add(f[0])
    data_callers = collections.defaultdict(set)
    for p, drop, _, _, methods in F.vtables:
        for m in ((drop,) if drop else ()) + methods:
            data_callers[m] |= vt_refs[p]
    for va, cs in got_callers.items():
        data_callers[va] |= cs
    F.data_callers = data_callers
    return F, collections.defaultdict(set, {va: F.callers[va] | data_callers[va] for va in set(F.callers) | set(data_callers)})


def callees(F, va):
    """Functions that va calls or jumps to directly, or calls or loads through a .got slot."""
    f = F.by[va]
    to = {t for _, _, t in f[4]} | {F.image_relative.get(t) for _, k, t in f[5] if k in ('branch', 'mem')}
    return {t for t in to if t in F.by and t != va}


def build():
    F, _ = F_and_callers()
    data_callers = F.data_callers
    reg, own = registry(), owners()
    comp = lambda va, travel=True: collections.Counter(
        F.component[p[0]] for p in F.locations[va] if p[0] in F.component and (travel or p not in F.travels))
    crate = lambda va: sorted({p[0].split('/src/')[0].rsplit('/', 1)[-1] for p in F.locations[va]
                               if p[0] not in F.component and not p[0].startswith(SYSROOT)})
    elsewhere = lambda va: (own.get(va, {}).get('class') == 'proved'
                            and own[va]['owner'] not in ('component:' + ME, ''))
    rows = {}
    for va, f in F.by.items():
        w = reg.get(va)
        if w is not None:
            if w['component'] == ME and not w.get('dependency'):
                rows[va] = ['A', 'registered' if w['end'] == f[1] else 'registered-extent-differs', w['id']]
            continue
        n = comp(va)
        if not n[ME]:
            continue
        if set(comp(va, False)) == {ME}:
            rows[va] = ['B', 'own-location', '']
        elif set(n) == {ME}:
            rows[va] = ['B', 'own-location-travelling', '']
        elif n[ME] > max(v for k, v in n.items() if k != ME):
            rows[va] = ['B', 'own-location-majority', ' '.join('%s:%d' % kv for kv in sorted(n.items()))]
        elif set(n) - {ME} <= LOWER:
            rows[va] = ['B', 'own-location-upward', ' '.join('%s:%d' % kv for kv in sorted(n.items()))]
        else:
            rows[va] = ['open', 'location-minority', ' '.join('%s:%d' % kv for kv in sorted(n.items()))]
    for va, label in mapped_seeds():
        if va in F.by and va not in rows and va not in reg and not elsewhere(va):
            rows[va] = ["M", "owner-inventory", label]
    counted_abm = {va for va, r in rows.items() if r[0] in ('A', 'B', 'M') and not elsewhere(va)}
    for va in F.by:
        if va in rows or va in reg or elsewhere(va) or set(comp(va)) - {ME}:
            continue
        callers = F.callers[va] | data_callers[va]
        if callers and all(c in reg and reg[c]['component'] == 'action-dispatch' and not reg[c].get('dependency')
                           for c in callers) and callees(F, va) & counted_abm:
            rows[va] = ['E', 'dispatch-entry', ' '.join(sorted('%x' % c for c in callers)[:4])]
    spread = {va for va, r in rows.items() if r[0] in ('A', 'B', 'M', 'E') and not elsewhere(va)}
    changed = True
    while changed:
        changed = False
        for va in F.by:
            if va in rows or va in reg:
                continue
            callers = F.callers[va] | data_callers[va]
            if not callers or not callers <= spread or set(comp(va)) - {ME}:
                continue
            how = 'got' if F.got_callers[va] - F.callers[va] else 'vtable' if data_callers[va] - F.callers[va] else 'call'
            if crate(va):
                rows[va] = ['library', 'only-' + ME + '-callers;' + how, ','.join(crate(va))]
            elif F.locations[va]:
                rows[va] = ['open', 'only-' + ME + '-callers;' + how, 'sysroot Locations only: generic library code or inlined; ' + own.get(va, {}).get('owner', '')]
            elif elsewhere(va):
                rows[va] = ['open', 'only-' + ME + '-callers;' + how, 'owners.tsv ' + own[va]['owner'] + ' ' + own[va]['rule']]
            else:
                rows[va] = ['C', 'private-callee;' + how, ' '.join(sorted('%x' % c for c in callers)[:4])]
                spread.add(va)
                changed = True
    out = []
    for va in sorted(rows):
        set_, rule, note = rows[va]
        o = own.get(va, {})
        out.append((va, F.by[va][1], set_, rule, note, o.get('owner', ''), o.get('class', ''), o.get('rule', '')))
    return out


def states():
    """start -> window with raw_equal, from the registered bodies and #115 themselves; the committed catalogue can be older."""
    sys.path.insert(0, str(PACKET.parents[2] / 'research/work-items/RE-001-node115-relocation-engine'))
    import engine
    image, files, out = engine.Image(), engine.Files(), {}
    for w in registry().values():
        if w['component'] == ME and w.get('comparison_mode') != 'extent-mismatch':
            size = w['end'] - w['start']
            body = files.body(w['source'], w['source'].get('length', size))
            out[w['start']] = {'end': w['end'], 'raw_equal': body == image.read(w['start'], size)}
    return out


def summarize(out):
    cmp = states()
    s = collections.defaultdict(lambda: [0, 0, 0, 0, 0])
    for va, end, set_, rule, *_ in out:
        k = s[set_ + ' ' + rule.split(';')[0]]
        k[0] += 1; k[1] += end - va
        w = cmp.get(va)
        if w and w['end'] == end:
            k[2] += 1; k[3] += bool(w['raw_equal']); k[4] += end - va
    counted = [r for r in out if r[2] in ('A', 'B', 'M', 'E', 'C')]
    total = {'functions': len(counted), 'bytes': sum(e - v for v, e, *_ in counted)}
    compared = [r for r in counted if r[0] in cmp and cmp[r[0]]['end'] == r[1]]
    total['compared'] = len(compared)
    total['raw_equal'] = sum(bool(cmp[r[0]]['raw_equal']) for r in compared)
    total['normalized_only'] = total['compared'] - total['raw_equal']
    total['compared_bytes'] = sum(e - v for v, e, *_ in compared)
    return {'by_rule': {k: dict(zip(('functions', 'bytes', 'compared', 'raw_equal', 'compared_bytes'), v)) for k, v in sorted(s.items())},
            'total_function_windows': total}


def main():
    out = build()
    summary = summarize(out)
    print(json.dumps(summary, indent=1))
    if '--write' in sys.argv:
        head = 'start_va\tend_va\tsize\tset\trule\tnote\towners_owner\towners_class\towners_rule\n'
        (PACKET / 'inventory.tsv').write_text(head + ''.join(
            '0x%x\t0x%x\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n' % (v, e, e - v, s_, r, n, o, c, ru) for v, e, s_, r, n, o, c, ru in out))
        (PACKET / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')


if __name__ == '__main__':
    main()
