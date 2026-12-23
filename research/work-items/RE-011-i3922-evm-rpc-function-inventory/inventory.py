"""Caller- and data-backed function inventory of evm-rpc in node #115 (issue #3922).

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

ME = 'evm-rpc'
SYSROOT = ('/rustc/',)
LOWER = {'foundation', 'serialization', 'storage', 'transport', 'constants', 'abci', 'action-wire',
         'action-dispatch', 'exchange', 'orderbook', 'risk', 'assets', 'fees', 'vaults', 'bridge',
         'evm', 'staking', 'dex-registry', 'l1-shared'}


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
    """Decoded functions and every caller of each: direct calls, address-taken references and vtables that hold it."""
    F = Features(decode.Image(), decode.load())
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
    F.data_callers = data_callers
    return F, collections.defaultdict(set, {va: F.callers[va] | data_callers[va] for va in set(F.callers) | set(data_callers)})


def closures():
    rows = (PACKET / 'closure-bodies.tsv').read_text().splitlines()[1:]
    return [tuple(int(x, 16) for x in r.split('\t')[:4]) for r in rows]


def typed_callees():
    rows = (PACKET / 'typed-callees.tsv').read_text().splitlines()[1:]
    return dict((int(r.split('\t')[0], 16), tuple(int(x, 16) for x in r.split('\t')[1:3])) for r in rows)


def got_addends():
    """R_X86_64_RELATIVE addend of every .got slot."""
    from elftools.elf.elffile import ELFFile
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as fh:
        elf = ELFFile(fh)
        got = elf.get_section_by_name('.got')
        lo, hi = got['sh_addr'], got['sh_addr'] + got['sh_size']
        return dict((r['r_offset'], r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                    if lo <= r['r_offset'] < hi and r['r_info_type'] == 8)


def reaches(f, callee, got):
    """f calls callee directly or through a .got slot that holds it."""
    return (any(t == callee for _, _, t in f[4])
            or any(k == 'branch' and got.get(t) == callee for _, k, t in f[5]))


def chain_ok(callers, body, shim, helper, origin):
    """The body has one caller (the shim), the shim one (the helper), the helper one (the origin)."""
    return callers[body] == {shim} and callers[shim] == {helper} and callers[helper] == {origin}


def build():
    F, all_callers = F_and_callers()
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
    for body, shim, helper, origin in closures():
        if (body not in reg and body not in rows and rows.get(origin, [''])[0] in ('A', 'B')
                and chain_ok(all_callers, body, shim, helper, origin)):
            rows[body] = ['B', 'closure-body', 'origin %x via helper %x and shim %x' % (origin, helper, shim)]
    spread = {va for va, r in rows.items() if r[0] in ('A', 'B') and not elsewhere(va)}
    typed, got = typed_callees(), got_addends()
    first_party = lambda va: va in reg and reg[va]['component'] not in ('', None) and not reg[va].get('dependency')
    changed = True
    while changed:
        changed = False
        for va in F.by:
            if va in rows or va in reg:
                continue
            callers = F.callers[va] | data_callers[va]
            if not callers or not callers <= spread or set(comp(va)) - {ME}:
                continue
            how = 'vtable' if data_callers[va] - F.callers[va] else 'call'
            if crate(va):
                rows[va] = ['library', 'only-' + ME + '-callers;' + how, ','.join(crate(va))]
            elif (F.locations[va] and va in typed and callers == {typed[va][0]}
                  and first_party(typed[va][1]) and reaches(F.by[va], typed[va][1], got)):
                rows[va] = ['C', 'typed-callee;' + how, 'only caller %x; calls first-party %x (%s); sysroot Locations only' % (
                    typed[va][0], typed[va][1], reg[typed[va][1]]['component'])]
                spread.add(va)
                changed = True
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
    counted = [r for r in out if r[2] in ('A', 'B', 'C')]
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
