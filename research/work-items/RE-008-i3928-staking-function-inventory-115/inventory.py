"""Caller- and data-backed function inventory of staking in node #115 (issue #3928).

The captured binary is read as data and never run. Rules are in README.md.
Usage: python3 inventory.py [--write]   (prints the summary; --write also rewrites inventory.tsv and summary.json)
"""
import collections, gzip, json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
sys.path.insert(0, str(OWNERS))
import decode  # noqa: E402
from features import Features  # noqa: E402

ME = 'staking'
SYSROOT = ('/rustc/',)
LOWER = {'foundation', 'transport'}
COUNTED = ('A', 'B', 'M', 'C', 'T', 'P')
API_MIN = 2


FOREIGN_PATHS = ("l1/src/action/", "l1/src/exchange/")
TWIN_MIN = 8


def field_tokens():
    """Field names and struct texts that a function loads (RE-008-i3928-staking-residual-ownership-115 image115)."""
    sys.path.insert(0, str(PACKET.parent / 'RE-008-i3928-staking-residual-ownership-115'))
    from image115 import Image
    img = Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    return lambda va: frozenset(t for t in img.tokens(va) if t.startswith(('field:', 'text:struct ')))


def twin_of(va, tok, a_tokens):
    """An A window whose field and struct tokens (at least TWIN_MIN) all appear in this function."""
    mine = tok(va)
    return next((a for a in sorted(a_tokens) if a_tokens[a] <= mine), None)


def mapped_seeds():
    """Functions of the staking mapped inventory closure or code region (RE-008-node115-staking-mapped-inventory),
    except rows whose cited source path belongs to another component."""
    import csv
    path = ROOT / "research/work-items/RE-008-node115-staking-mapped-inventory/inventory.tsv"
    for r in csv.DictReader(path.open(), delimiter="	"):
        if "1" in (r["in_closure"], r["in_cgu_region"]) and not any(f in r["label"] for f in FOREIGN_PATHS):
            yield int(r["start_va"], 16), r["label"]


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


def got_callers(starts):
    """Callers through GOT slots: every call or jmp [rip+disp32] whose slot holds an R_X86_64_RELATIVE target."""
    import bisect
    sys.path.insert(0, str(ROOT / 'tools'))
    import x86_115
    img = x86_115.load_image(ROOT / 'artifacts/node/115/hl-node')
    rel, blob, text = img.relative(), img.blob, img.named['.text']
    va, off, size = text['address'], text['offset'], text['size']
    out = collections.defaultdict(set)
    code = bytes(blob[off:off + size])
    for m in re.finditer(rb'(?=\xff[\x15\x25])', code):
        at = m.start()
        disp = int.from_bytes(code[at + 2:at + 6], 'little', signed=True)
        target = rel.get(va + at + 6 + disp)
        j = bisect.bisect_right(starts, va + at) - 1
        if target is not None and j >= 0:
            out[target].add(starts[j])
    return out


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
            rows[va] = ["M", "mapped-closure", label]
    spread = {va for va, r in rows.items() if r[0] in ('A', 'B', 'M') and not elsewhere(va)}
    tok = field_tokens()
    a_tokens = {va: tok(va) for va, r in rows.items() if r[0] == 'A'}
    a_tokens = {va: t for va, t in a_tokens.items() if len(t) >= TWIN_MIN}
    got = got_callers(sorted(F.by))
    changed = True
    while changed:
        changed = False
        for va in F.by:
            if va in rows or va in reg:
                continue
            callers = F.callers[va] | data_callers[va]
            if not callers or not callers | got[va] <= spread or set(comp(va)) - {ME}:
                continue
            how = 'vtable' if data_callers[va] - F.callers[va] else 'call'
            twin = twin_of(va, tok, a_tokens) if crate(va) else None
            if twin is not None:
                rows[va] = ['T', 'derive-twin;' + how, '%x' % twin]
                spread.add(va)
                changed = True
            elif crate(va):
                rows[va] = ['library', 'only-' + ME + '-callers;' + how, ','.join(crate(va))]
            elif F.locations[va]:
                rows[va] = ['open', 'only-' + ME + '-callers;' + how, 'sysroot Locations only: generic library code or inlined; ' + own.get(va, {}).get('owner', '')]
            elif elsewhere(va):
                rows[va] = ['open', 'only-' + ME + '-callers;' + how, 'owners.tsv ' + own[va]['owner'] + ' ' + own[va]['rule']]
            else:
                rows[va] = ['C', 'private-callee;' + how, ' '.join(sorted('%x' % c for c in callers)[:4])]
                spread.add(va)
                changed = True
    counted = {va for va, r in rows.items() if r[0] in COUNTED}
    callees = collections.defaultdict(set)
    for va, cs in F.callers.items():
        for c in cs:
            callees[c].add(va)
    for va in sorted(F.by):
        if va in rows or va in reg or elsewhere(va) or set(comp(va)) - {ME}:
            continue
        callers = F.callers[va] | data_callers[va] | got[va]
        mine = callees[va] & counted
        if callers & counted and len(mine) >= API_MIN:
            rows[va] = ['P', 'api;%d/%d-callers;%d-callees' % (len(callers & counted), len(callers), len(mine)),
                        ' '.join(sorted('%x' % c for c in callers - counted)[:4])]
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
    counted = [r for r in out if r[2] in COUNTED]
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
    print(json.dumps(summary, indent=1, sort_keys=True))
    if '--write' in sys.argv:
        head = 'start_va\tend_va\tsize\tset\trule\tnote\towners_owner\towners_class\towners_rule\n'
        (PACKET / 'inventory.tsv').write_text(head + ''.join(
            '0x%x\t0x%x\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n' % (v, e, e - v, s_, r, n, o, c, ru) for v, e, s_, r, n, o, c, ru in out))
        (PACKET / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
