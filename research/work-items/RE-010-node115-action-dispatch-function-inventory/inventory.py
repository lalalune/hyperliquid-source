"""Caller- and data-backed function inventory of action-dispatch in node #115 (issue #3924).

Adapted from RE-010-node115-action-wire-function-inventory (same rules, ME = action-dispatch; seed set M is the
three-router entry inventory plus owner-table proved rows).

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

ME = 'action-dispatch'
SYSROOT = ('/rustc/',)
LOWER = {'foundation', 'transport'}


# Outer-router callers of the timed and recording copies whose central counterpart 0x2c71250 (exchange block-end
# action caller, end_block.rs:194) is registered under exchange. They are the end-of-block functions that call the
# router, not dispatch code; issue 3924 lists 0x5605ee0 as an exchange lead. Not counted.
ELSEWHERE = {
    0x5605ee0: 'timed outer-router caller; central counterpart 0x2c71250 registered exchange',
    0x5601e50: 'recording outer-router caller; central counterpart 0x2c71250 registered exchange',
}

_SEEDS = None


def mapped_seeds():
    global _SEEDS
    if _SEEDS is None:
        _SEEDS = list(_mapped_seeds())
    return _SEEDS


def _mapped_seeds():
    """Functions that the binary ties to action-dispatch: every function of RE-010-node115-action-entry-inventory
    (the three outer and inner routers, their 92-entry jump-table arms followed to wrappers and handlers, the direct
    callers of each outer router and the admission helpers called by every wrapper of a copy), and every row that the
    RE-001 owner table owners.tsv.gz proves for component:action-dispatch by a binary rule. The rule
    registered-component is left out: it repeats an old registry label, not the binary."""
    import importlib.util
    path = ROOT / 'research/work-items/RE-010-node115-action-entry-inventory/inventory.py'
    spec = importlib.util.spec_from_file_location('action_entry_inventory', path)
    entry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    _, everything, _, _, _ = entry.build()
    for va in sorted(everything):
        yield va, 'router-entry'
    for va, o in owners().items():
        if (o.get("class") == "proved" and o.get("owner") == "component:" + ME
                and o.get("rule") != "registered-component"):
            yield va, "owners-proved-" + o.get("rule", "")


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
    """Decoded functions and every caller of each: direct calls, address-taken references, vtables that hold it and
    indirect calls or jumps through a .got slot whose R_X86_64_RELATIVE addend is the function."""
    img = decode.Image()
    F = Features(img, decode.load())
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
    got = {place: addend for place, addend in img.relative.items() if img.inside('.got', place, 8) and addend in F.by}
    got_callers = collections.defaultdict(set)
    for f in F.functions:
        for _, kind, to in f[5]:
            if kind == 'branch' and to in got:
                got_callers[got[to]].add(f[0])
    for m, c in got_callers.items():
        data_callers[m] |= c
    F.data_callers = data_callers
    F.got_callers = got_callers
    return F, collections.defaultdict(set, {va: F.callers[va] | data_callers[va] for va in set(F.callers) | set(data_callers)})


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
    for va, note in ELSEWHERE.items():
        if va in F.by and va not in rows and va not in reg:
            rows[va] = ['open', 'router-caller-elsewhere', note]
    for va, label in mapped_seeds():
        if va in F.by and va not in rows and va not in reg and not elsewhere(va):
            rows[va] = ["M", "owner-inventory", label]
    spread = {va for va, r in rows.items() if r[0] in ('A', 'B', 'M') and not elsewhere(va)}
    changed = True
    while changed:
        changed = False
        for va in F.by:
            if va in rows or va in reg:
                continue
            callers = F.callers[va] | data_callers[va]
            if not callers or not callers <= spread or set(comp(va)) - {ME}:
                continue
            extra = data_callers[va] - F.callers[va]
            how = ('got' if extra <= F.got_callers[va] else 'vtable') if extra else 'call'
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


def summarize(out):
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
    cmp = {w['start']: w for w in cov['windows'] if w['component'] == ME}
    s = collections.defaultdict(lambda: [0, 0, 0, 0, 0])
    for va, end, set_, rule, *_ in out:
        k = s[set_ + ' ' + rule.split(';')[0]]
        k[0] += 1; k[1] += end - va
        w = cmp.get(va)
        if w and w['end'] == end:
            k[2] += 1; k[3] += bool(w['raw_equal']); k[4] += end - va
    counted = [r for r in out if r[2] in ('A', 'B', 'M', 'C')]
    total = {'functions': len(counted), 'bytes': sum(e - v for v, e, *_ in counted)}
    compared = [r for r in counted if r[0] in cmp and cmp[r[0]]['end'] == r[1]]
    total['compared'] = len(compared)
    total['raw_equal'] = sum(bool(cmp[r[0]]['raw_equal']) for r in compared)
    total['normalized_only'] = sum(bool(cmp[r[0]]['relocation_qualified']) and not cmp[r[0]]['raw_equal'] for r in compared)
    total['differs_outside_relocations'] = total['compared'] - total['raw_equal'] - total['normalized_only']
    total['compared_bytes'] = sum(e - v for v, e, *_ in compared)
    return {'by_rule': {k: dict(zip(('functions', 'bytes', 'compared', 'raw_equal', 'compared_bytes'), v)) for k, v in sorted(s.items())},
            'total_function_windows': total}


def main():
    out = build()
    summary = summarize(out)
    print(json.dumps(summary, indent=1, sort_keys=True))
    if '--write' in sys.argv:
        head = 'start_va\tend_va\tsize\tset\trule\tnote\towners_owner\towners_class\towners_rule\n'
        (PACKET / 'inventory.tsv').write_text(head + ''.join(
            '0x%x\t0x%x\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n' % (v, e, e - v, s_, r, n, o, c, ru) for v, e, s_, r, n, o, c, ru in out))
        (PACKET / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
