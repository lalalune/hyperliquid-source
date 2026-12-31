"""Keep full Rust symbol identities for the selected, non-reused RE-010 sections."""
from collections import defaultdict
import json
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-010-alt-action-deserializers'))
import rebuild as rust
from byte_progress import digest, require, compare


def encode(x):
    return (json.dumps(x, separators=(',', ':'), sort_keys=True)+'\n').encode()


def archive():
    rows = rust.unpack(json.loads((rust.HERE/'comparison.json').read_bytes()))
    again = rust.reused(rows)
    return {r['start']: r for r in rows if 0x1400000 <= r['start'] < 0x2624460
            and r['start'] not in again}


DATA = (rust.HERE/'bodies.bin').read_bytes()


def original(r):
    pos = r['source_offset']
    b = DATA[pos:pos+r['end']-r['start']]
    require(digest(b) == r['source_body_sha256'], 'changed Rust input')
    return b


def scope(path):
    """Local symbols are scoped to this object. Never merge across codegen runs."""
    data = path.read_bytes()
    table = {s['name']: s for s in rust.sections(data)}
    def part(name):
        s = table[name]
        return data[s['offset']:s['offset']+s['size']]
    names = part('.strtab')
    bindings = defaultdict(set)
    for n, info, *_ in struct.iter_unpack('<IBBHQQ', part('.symtab')):
        if n:
            bindings[names[n:names.index(b'\0', n)].decode()].add(info >> 4)
    return bindings


def extract(directory, rows):
    files = sorted((directory/rust.TRIPLE/'release/deps').glob('*.o'))
    units, shared = {}, {}
    for p in files:
        if p.read_bytes()[:4] == b'\x7fELF':
            units[p], static = rust.read_object(p)
            shared.update(static)
    index = defaultdict(list)
    for a, r in rows.items():
        index[r['symbol'], original(r)].append(a)
    found = defaultdict(list)
    for p, functions in units.items():
        bindings = None
        for name, body, fields in functions:
            for a in index.get((rust.short(name), body), ()):
                r = rows[a]
                if [f for f, _ in fields] != r['relocations']:
                    continue
                refs, symbols = [], []
                for f, (k, v) in fields:
                    if k == 'symbol' and f['kind'] == 2 and v in shared:
                        k, v = shared[v](f['addend'])
                    refs.append([k, rust.short(v) if k == 'symbol' else v])
                    if k == 'symbol' and f['kind'] in (4, 9) and f['addend'] == -4:
                        if bindings is None:
                            bindings = scope(p)
                        if bindings[v] in ({0}, {1}):
                            symbols.append([f['offset'], v, int(next(iter(bindings[v])))])
                if refs == r['refers']:
                    found[a].append([p.name, name, symbols])
    # Store only edges relevant to first-party subjects and their witnesses.
    unique = [(a, *opts[0]) for a, opts in sorted(found.items()) if len(opts) == 1]
    wanted = {sym for a, _, name, refs in unique if rust.own(name) and not rust.l1map(name)
              for _, sym, _ in refs}
    result = []
    for a, unit, name, refs in unique:
        kept = [ref for ref in refs if ref[1] in wanted]
        if kept or rust.own(name):
            result.append([a, unit, name, kept])
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('directories', nargs='+', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    rows = archive()
    tests = json.loads((HERE/'starts.json').read_bytes())
    selected = {a: rows[a] for a in tests}
    for directory in args.directories:
        if args.build:
            rust.FIXED.symlink_to(ROOT)
            try:
                rust.build(directory, int(directory.name))
            finally:
                rust.FIXED.unlink()
        require((directory/rust.TRIPLE/'release/alt-action-harness').is_file(), 'unfinished build')
        matches = extract(directory, selected)
        payload = encode(dict(target_sha256=rust.SHA, units=int(directory.name), matches=matches))
        path = HERE/f'cgu{directory.name}.json'
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, 'different compiler records')
        print(path.name, digest(payload), len(matches), flush=True)
        if directory.name in ('16', '5'):
            from callees import check
            check(directory, matches, args.write)
