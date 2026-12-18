"""Resolve PLT32 symbols in the ThinLTO outputs of the decoder harness."""
from collections import defaultdict
import json

from extract import HERE, digest, encode, require, rust, scope


def definitions(directory, matches):
    wanted = set()
    for _, unit, name, refs in matches:
        if rust.own(name) and not rust.l1map(name):
            wanted.update((symbol, '' if bind else unit) for _, symbol, bind in refs)
    found = defaultdict(list)
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        bindings = None
        for symbol, code, fields in rust.read_object(path)[0]:
            if (symbol, '') not in wanted and (symbol, path.name) not in wanted:
                continue
            if bindings is None:
                bindings = scope(path)
            if bindings[symbol] not in ({0}, {1}):
                continue
            key = (symbol, '' if bindings[symbol] == {1} else path.name)
            if key in wanted:
                found[key].append([path.name, code.hex(), [f for f, _ in fields]])
    return [[*key, *opts[0]] for key, opts in sorted(found.items()) if len(opts) == 1]


def check(directory, matches, write):
    n = int(directory.name)
    records = definitions(directory, matches)
    raw = encode(dict(target_sha256=rust.SHA, units=n, records=records))
    path = HERE/f'definitions{n}.json'
    if write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'changed definitions')
    print(path.name, digest(raw), len(records), flush=True)


def candidates(image, rows, objects):
    sizes = defaultdict(list)
    for va, end in image.ends.items():
        if 0x1400000 <= va < 0x2624460:
            sizes[end-va].append(va)
    for n in (16, 5):
        doc = json.loads((HERE/f'definitions{n}.json').read_bytes())
        require(doc['target_sha256'] == rust.SHA and doc['units'] == n, 'wrong helper build')
        index = defaultdict(list)
        obj, = [o for o in objects if o['units'] == n]
        for a, unit, _, refs in obj['matches']:
            if a not in rows:
                continue
            calls = {f['offset'] for f in rows[a]['relocations'] if f['kind'] == 4}
            for off, symbol, bind in refs:
                if off in calls:
                    index[symbol, '' if bind else unit].append((a, off))
        for i, (sym, local, unit, text, fields) in enumerate(doc['records']):
            sites = index[sym, local]
            if not sites:
                continue
            code = bytes.fromhex(text)
            require(not local or local == unit, 'local helper scope')
            fixed = set(range(len(code)))
            for f in fields:
                off = f['offset']
                block = set(range(off, off+4))
                require(f['width'] == 4 and f['kind'] in (2, 4, 9) and block <= fixed
                        and code[off:off+4] == bytes(4), 'bad helper field')
                fixed -= block
            if len(fixed) < 32:
                continue
            # Unguided by the call displacement. Exclude each caller itself.
            hits = []
            for va in sizes[len(code)]:
                if any(va == a for a, _ in sites):
                    continue
                target = image.body(va)
                if all(code[j] == target[j] for j in fixed):
                    hits.append(va)
            yield (n, i), sorted(sites), sorted(hits), code, fields


def resolve(image, rows, objects, predictions):
    from byte_progress import compare
    by_site = defaultdict(list)
    data = []
    for key, sites, hits, code, fields in candidates(image, rows, objects):
        for site in sites:
            by_site[site].append((key, hits))
        data.append(dict(definition=key, callers=sites, matches=hits))
    measured = []
    for site, options in sorted(by_site.items()):
        a, off = site
        choices = set.union(*(set(hits) for _, hits in options))
        if site not in predictions and len(choices) == 1 and all(hits for _, hits in options):
            predictions[site] = dict(basis='callee', address=next(iter(choices)))
        observed = image.operand(a, off)
        if not 0x1400000 <= observed < 0x2624460:
            continue
        for (n, i), hits in options:
            record = definitions_cache(n)[i]
            body, fields = bytes.fromhex(record[-2]), record[-1]
            target = image.body(observed)
            diff = compare(body, target, fields) if len(body) == len(target) else None
            require((diff is not None and diff['relocation_qualified']) == (observed in hits),
                    'candidate disagreement')
            measured.append(dict(start=a, offset=off, definition=[n, i], target=observed,
                                 source_size=len(body), target_size=len(target), target_sha256=digest(target),
                                 metrics=diff))
    print('helper comparisons', len(measured), 'qualified',
          len({(x['start'], x['offset']) for x in measured if x['metrics'] and
               x['metrics']['relocation_qualified']}), 'distinct sites')
    return dict(candidates=data, comparisons=measured)


from functools import lru_cache


@lru_cache(None)
def definitions_cache(n):
    return json.loads((HERE/f'definitions{n}.json').read_bytes())['records']
