"""Check the disposition of every library-owned function of node #115 that no window compares.

  verify.py             the listed frames: extent, digest, Locations, strings, slots, direct calls (seconds)
  verify.py --callers   also the direct callers and the equal bodies (decodes all of .text, about two minutes)
  verify.py --open      also recompute the open set from the owner table and the registry (needs owners.tsv.gz from
                        Git LFS, or --owners FILE)
  verify.py --write     rewrite facts.tsv from the binary (with --callers)

The binary is read as data and never run.
"""
import bisect, collections, csv, gzip, hashlib, io, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWNERS = HERE.parent / 'RE-001-node115-function-owners'
sys.path[:0] = [str(OWNERS), str(ROOT / 'tools')]
import decode  # noqa: E402

COLUMNS = ['start', 'bytes', 'sha256', 'owner_table', 'rule', 'callers', 'data_slots', 'equal_bodies', 'locations', 'calls']
ROLES = {'library': {'rust-core', 'rust-alloc', 'rust-std'}, 'glue': {'rust-core'}, 'vendored': {'vendored-crates'},
         'first-party': {'-'}, 'undecided': {'-', 'rust-core', 'rust-alloc', 'rust-std'}}


def table(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def own_facts(image, function):
    """What one frame says by itself."""
    start, end, _, _, calls, refs, texts, indirect, whole = function
    got = lambda p: image.relative.get(p) if image.inside('.got', p, 8) else None
    locations, targets = set(), collections.Counter(to for _, _, to in calls)
    for _, kind, to in refs:
        if kind == 'branch' and got(to):
            targets[got(to)] += 1
        if image.inside('.data.rel.ro', to) and image.location(to):
            file, line, _ = image.location(to)
            locations.add(f"{file.split('/library/')[-1]}:{line}")
    return {'start': hex(start), 'bytes': str(end - start),
            'sha256': hashlib.sha256(image.read('.text', start, end - start)).hexdigest(),
            'locations': ' '.join(sorted(locations)) or '-',
            'calls': ' '.join(f'{to:#x}*{n}' for to, n in sorted(targets.items())) or '-'}, texts, whole


def slots(image, wanted):
    found = collections.defaultdict(list)
    for place, to in sorted(image.relative.items()):
        if to in wanted and not image.inside('.got', place, 8):
            found[to].append(hex(place))
    return found


def callers(image, functions, wanted):
    found, equal, digest = collections.defaultdict(set), collections.defaultdict(list), {}
    for f in functions:
        if f[0] in wanted:
            digest[f[3], f[1] - f[0]] = 1
    for f in functions:
        if (f[3], f[1] - f[0]) in digest:
            equal[f[3], f[1] - f[0]].append(f[0])
        for _, _, to in f[4]:
            if to in wanted:
                found[to].add(f[0])
        for _, kind, to in f[5]:
            to = image.relative.get(to) if kind == 'branch' and image.inside('.got', to, 8) else None
            if to in wanted:
                found[to].add(f[0])
    same = {f[0]: [x for x in equal[f[3], f[1] - f[0]] if x != f[0]] for f in functions if f[0] in wanted}
    return found, same


def open_set(path):
    """Rows of the owner table that belong to the Rust sysroot and overlap no registered window."""
    import byte_progress
    windows = sorted((w['start'], w['end']) for w in byte_progress.load_registry(ROOT)['windows'])
    starts = [a for a, _ in windows]
    raw = Path(path).read_bytes()
    if raw[:7] == b'version':
        raise SystemExit('owners.tsv.gz is a Git LFS pointer; give the real file with --owners')
    rows = {r['start_va']: r for r in csv.DictReader(io.StringIO(gzip.decompress(raw).decode()), delimiter='\t')}
    rows.update((r['start_va'], r) for r in table(OWNERS / 'owners-patch.tsv'))
    rows = [r for r in rows.values() if r['owner'].startswith('sysroot:')]
    out = {}
    for r in rows:
        a, b = int(r['start_va'], 16), int(r['end_va'], 16)
        i = bisect.bisect_left(starts, b) - 1
        if i < 0 or windows[i][1] <= a:
            out[a] = r
    return len(rows), out


_BINARY = {}


def binary():
    """The image, the frames of .text and a cache of decoded frames."""
    if not _BINARY:
        image = decode._IMAGE = decode.Image()
        _BINARY.update(image=image, extents={a: (a, b, l) for a, b, l in decode.extents()}, decoded={})
    return _BINARY


def frames(wanted):
    """Facts and strings of the wanted frames, from the binary alone."""
    b = binary()
    b['decoded'].update((f[0], f) for f in decode._decode([b['extents'][a] for a in sorted(wanted - set(b['decoded']))]))
    slot, facts, strings, bad = slots(b['image'], wanted), {}, {}, []
    for a in sorted(wanted):
        fact, texts, whole = own_facts(b['image'], b['decoded'][a])
        fact['data_slots'] = ' '.join(slot[a]) or '-'
        facts[hex(a)], strings[hex(a)] = fact, texts
        if not whole:
            bad.append(f'{a:#x}: decoding does not cover the frame')
    return facts, strings, bad


def problems(rows, facts=None, stored=None):
    """Everything wrong with the ledger rows, given facts.tsv and the binary."""
    starts, bad = [int(r['start'], 16) for r in rows], []
    if starts != sorted(set(starts)):
        bad.append('dispositions.tsv: duplicate or unsorted start')
    unknown = set(starts) - set(binary()['extents'])
    if unknown:
        return bad + [f'{a:#x}: not an FDE start' for a in sorted(unknown)]
    derived, strings, more = frames(set(starts))
    bad += more
    facts = facts or derived
    if stored is None:
        stored = {r['start']: r for r in table(HERE / 'facts.tsv')}
    if set(stored) != set(facts):
        bad.append('facts.tsv and dispositions.tsv list different functions')
    for start, fact in facts.items():
        bad += [f'{start}: {k} differs from facts.tsv' for k, v in fact.items() if stored.get(start, {}).get(k) != v]
    components = {c['id'] for c in json.loads((ROOT / 'research/components.json').read_text())['components']}
    for r in rows:
        start, fact = r['start'], stored.get(r['start'], {})
        if r['dependency'] not in ROLES.get(r['role'], ()):
            bad.append(f'{start}: role {r["role"]} with dependency {r["dependency"]}')
        if r['owner'] not in components and (r['owner'], r['role']) != ('-', 'undecided'):
            bad.append(f'{start}: owner {r["owner"]} is not a component')
        if not r['what'] or not r['open_because']:
            bad.append(f'{start}: empty reason')
        # The kind of evidence named must exist in the binary.
        proof = {'location': fact.get('locations') != '-', 'slot': fact.get('data_slots') != '-',
                 'caller': fact.get('callers') != '-', 'callee': fact.get('calls') != '-',
                 'string': bool(strings[start]), 'shape': True, 'packet': r['packet'] != '-'}
        if not proof.get(r['basis']):
            bad.append(f'{start}: no evidence of kind {r["basis"]}')
        if r['packet'] != '-':
            folder = HERE.parent / r['packet']
            names = folder.is_dir() and any(start.encode() in p.read_bytes() for p in sorted(folder.rglob('*')) if p.is_file())
            if not folder.is_dir() or (r['packet_names_it'] == 'yes') != names:
                bad.append(f'{start}: packet_names_it is not {r["packet_names_it"]}')
    return bad


def main(argv):
    rows = table(HERE / 'dispositions.tsv')
    wanted, bad = {int(r['start'], 16) for r in rows}, []
    facts = frames(wanted & set(binary()['extents']))[0]
    if '--callers' in argv:
        found, same = callers(binary()['image'], decode.load(), wanted)
        for start, fact in facts.items():
            a = int(start, 16)
            fact['callers'] = ' '.join(map(hex, sorted(found[a]))) or '-'
            fact['equal_bodies'] = ' '.join(map(hex, same[a])) or '-'
    if '--open' in argv:
        path = argv[argv.index('--owners') + 1] if '--owners' in argv else OWNERS / 'owners.tsv.gz'
        total, now = open_set(path)
        print(f'owner table: {total} library functions; {len(now)} overlap no window '
              f'({sum(int(r["size"]) for r in now.values())} bytes)')
        bad += [f'{a:#x}: open but without a disposition' for a in sorted(set(now) - wanted)]
        done = sorted(wanted - set(now))
        print(f'registered since the ledger was written: {len(done)}', *map(hex, done))
        for a, r in now.items():
            if hex(a) in facts:
                facts[hex(a)].update(owner_table=r['owner'], rule=r['rule'])
    if '--write' in argv:
        with open(HERE / 'facts.tsv', 'w', newline='') as f:
            w = csv.DictWriter(f, COLUMNS, delimiter='\t', lineterminator='\n')
            w.writeheader()
            w.writerows(facts[r['start']] for r in rows)
    stored = {r['start']: r for r in table(HERE / 'facts.tsv')}
    bad += problems(rows, facts, stored)
    for role in ROLES:
        sizes = [int(stored[r['start']]['bytes']) for r in rows if r['role'] == role]
        print(f'{role:12} {len(sizes):4} functions {sum(sizes):8} bytes')
    print(f'{"total":12} {len(rows):4} functions {sum(int(r["bytes"]) for r in stored.values()):8} bytes')
    for line in bad:
        print('FAIL', line)
    print(f'{len(bad)} failures')
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
