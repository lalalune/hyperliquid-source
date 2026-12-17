"""Which node 115 functions do panic Locations and direct callers tie to Rust core and std? Static reading only.

Reuses the Location, lea and call-edge reading of RE-002-node115-alloc-evidence-inventory, with core and std as the
library under test. Per library L:
  T1   every Location file the function references is library/L
  T1b  library/L plus other standard library files (alloc, core, std, std /rust/deps) only
  T2   no Location; every direct caller is a registered window tagged rust-L
Library any (one list, not per library):
  T2b  no Location; every direct caller is a registered rust-alloc, rust-core or rust-std window, not all of one tag
  X    library/L next to a vendored-crate or first-party Location
A range with both core and std Locations goes to the library it references more often (core on a tie).
Registered ranges (a window with the exact unwind extent) measure each tier: the share tagged rust-L.
Open ranges (no window touches them) are listed. The target is never run.
"""
import argparse, bisect, collections, csv, hashlib, importlib.util, json, sys
from pathlib import Path

import numpy as np

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents

_spec = importlib.util.spec_from_file_location(
    'alloc_inventory', ROOT / 'research/work-items/RE-002-node115-alloc-evidence-inventory/inventory.py')
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)

LIBS = ['core', 'std', 'any']
STDLIB = frozenset(['alloc', 'core', 'std', 'std-deps'])
RUST = frozenset(['rust-alloc', 'rust-core', 'rust-std'])
TIERS = {'core': ['T1', 'T1b', 'T2', 'X'], 'std': ['T1', 'T1b', 'T2', 'X'], 'any': ['T2b']}


def read():
    data = A.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != A.SHA:
        raise SystemExit('target digest')
    sec = A.sections(data)
    tva, toff, tsize = sec['.text']
    t = np.frombuffer(data, dtype=np.uint8, count=tsize, offset=toff)
    locs = A.locations(data, sec)
    ranges = sorted([r['start'], r['end']] for r in fde_extents(data)[1] if r['section'] == '.text')
    starts = [s for s, _ in ranges]

    def holder(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < ranges[i][1] else None

    p = np.nonzero((t[:-6] == 0x48) | (t[:-6] == 0x4c))[0]
    p = p[(t[p + 1] == 0x8d) & (t[p + 2] & 0xc7 == 5)]
    dest = tva + p + 7 + A.rel32(t, p + 3)
    hit = np.isin(dest, np.array(sorted(locs)))
    refs = collections.defaultdict(set)
    files = collections.defaultdict(collections.Counter)
    for at, to in zip(p[hit].tolist(), dest[hit].tolist()):
        f = holder(tva + at)
        if f is not None:
            refs[f].add(locs[to][0])
            files[f][(locs[to][0], A.short(locs[to][1]))] += 1
    q = np.nonzero(t[:-4] == 0xe8)[0]
    callee = tva + q + 5 + A.rel32(t, q + 1)
    ok = np.isin(callee, np.array(starts))
    callers = collections.defaultdict(set)
    for at, to in zip(q[ok].tolist(), callee[ok].tolist()):
        f = holder(tva + at)
        if f is not None and f != to:
            callers[to].add(f)
    return locs, ranges, refs, files, callers, int(hit.sum())


def run():
    locs, ranges, refs, files, callers, leas = read()
    extent = dict(ranges)
    windows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    owner = {}
    for w in windows:
        if extent.get(w['start']) == w['end']:
            owner[w['start']] = w.get('dependency') or 'first-party'
    covered = sorted([w['start'], w['end']] for w in windows)
    opens = [s for s, _ in covered]
    reach = list(np.maximum.accumulate([e for _, e in covered]))

    def touched(s, e):
        i = bisect.bisect_left(opens, e)
        return i > 0 and reach[i - 1] > s

    def tier(a, lib):
        r = refs.get(a)
        if lib == 'any':
            cs = callers.get(a)
            if r or not cs or not all(owner.get(x) in RUST for x in cs):
                return None
            return None if len({owner[x] for x in cs}) == 1 else 'T2b'
        if r:
            if lib not in r:
                return None
            if {'core', 'std'} <= r:
                n = collections.Counter(c for (c, _), k in files[a].items() for _ in range(k))
                if lib != ('core' if n['core'] >= n['std'] else 'std'):
                    return None
            if r == {lib}:
                return 'T1'
            return 'T1b' if r <= STDLIB else 'X'
        cs = callers.get(a)
        if cs and all(owner.get(x) == 'rust-' + lib for x in cs):
            return 'T2'
        return None

    out = {}
    rows = []
    open_ranges = [(s, e) for s, e in ranges if s not in owner and not touched(s, e)]
    for lib in LIBS:
        dep = 'rust-' + lib if lib != 'any' else 'rust-core'
        mine = []
        for s, e in open_ranges:
            k = tier(s, lib)
            if k is None:
                continue
            fl = [f for (c, f), _ in files[s].most_common() if c == lib or lib == 'any']
            mine.append({'library': lib, 'start': hex(s), 'end': hex(e), 'bytes': e - s, 'tier': k,
                         'library_location_files': ','.join(fl),
                         'location_classes': ','.join(sorted(refs.get(s, []))),
                         'direct_callers': len(callers.get(s, []))})
        tiers = {}
        for name in TIERS[lib]:
            c, b = collections.Counter(), collections.Counter()
            sel = [(a, o) for a, o in owner.items() if tier(a, lib) == name]
            for a, o in sel:
                c[A.group(o)] += 1
                b[A.group(o)] += extent[a] - a
            bands = []
            for lo, hi in [[0, 1024], [1024, 4096], [4096, 1 << 40]]:
                s2 = [o for a, o in sel if lo <= extent[a] - a < hi]
                here = [r for r in mine if r['tier'] == name and lo <= r['bytes'] < hi]
                bands.append({'from': lo, 'below': hi, 'registered': len(s2), 'registered_' + dep: s2.count(dep),
                              'open': len(here)})
            here = [r for r in mine if r['tier'] == name]
            tiers[name] = {'registered': sum(c.values()), 'registered_bytes': sum(b.values()),
                           'registered_by_owner': dict(sorted(c.items())),
                           'registered_bytes_by_owner': dict(sorted(b.items())),
                           'open': len(here), 'open_bytes': sum(r['bytes'] for r in here), 'by_size': bands}
        by_file, by_bytes = collections.Counter(), collections.Counter()
        for r in mine:
            if r['tier'] in ['T1', 'T1b'] and r['library_location_files']:
                top = r['library_location_files'].split(',')[0]
                by_file[top] += 1
                by_bytes[top] += r['bytes']
        reg = [a for a, o in owner.items() if o == dep]
        reached = sum(1 for a in reg if tier(a, lib) is not None)
        out[lib] = {'registered': {'ranges': len(reg), 'bytes': sum(extent[a] - a for a in reg),
                                   'reached_by_a_tier': reached},
                    'tiers': tiers,
                    't1_t1b_open_by_first_file': [[f, n, by_bytes[f]] for f, n in by_file.most_common(25)]}
        rows += mine
    once = collections.Counter()
    for a, o in owner.items():
        fl = [f for (c, f), _ in files[a].most_common() if c == 'std']
        if fl and fl[0] == 'sync/once.rs':
            once[('from_1024' if extent[a] - a >= 1024 else 'below_1024') + ' ' + A.group(o)] += 1
    snapshot = {'registered_with_first_std_file_sync_once_rs': dict(sorted(once.items())),
                'target_sha256': A.SHA, 'unwind_ranges': len(ranges),
                'locations': dict(sorted(collections.Counter(k for k, _ in locs.values()).items())),
                'location_leas': leas, 'ranges_with_location': len(refs),
                'registered_exact_ranges': len(owner), 'open_ranges': len(open_ranges), 'libraries': out}
    return snapshot, rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args(argv)
    snapshot, rows = run()
    text = json.dumps(snapshot, indent=1, sort_keys=True) + '\n'
    print(text, end='')
    if args.write:
        (PACKET / 'snapshot.json').write_text(text)
        with (PACKET / 'open.tsv').open('w', newline='') as handle:
            w = csv.DictWriter(handle, fieldnames=list(rows[0]), delimiter='\t', lineterminator='\n')
            w.writeheader()
            w.writerows(rows)


if __name__ == '__main__':
    main(sys.argv[1:])
