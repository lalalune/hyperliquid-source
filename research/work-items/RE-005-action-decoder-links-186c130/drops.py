"""Test co-location of VoteGlobalAction, ValidatorL1VoteAction and OutcomeDeployOperation."""
import json
import struct
from collections import defaultdict
from extract import HERE, digest, encode, original, require, rust, scope

VOTE, VALIDATOR, OUTCOME = 0x18a3bd0, 0x18a66f0, 0x18a5c80
FAMILY = (VOTE, VALIDATOR, OUTCOME)


def extract(directory, rows):
    obj = json.loads((HERE/f'cgu{directory.name}.json').read_bytes())
    (_, unit, vote, refs), = [row for row in obj['matches'] if row[0] == VOTE]
    path = directory/rust.TRIPLE/'release/deps'/unit
    bindings = scope(path)
    names = {off: sym for off, sym, bind in refs if bind == 0}
    funcs = rust.read_object(path)[0]
    records = []
    for a, symbol in zip(FAMILY, [vote, names[562], names[251]], strict=True):
        (_, code, fields), = [f for f in funcs if f[0] == symbol]
        require(code == original(rows[a]) and [f for f, _ in fields] == rows[a]['relocations']
                and rust.short(symbol) == rows[a]['symbol'], 'different drop')
        if a != VOTE:
            require(bindings[symbol] == {0}, 'drop not local')
        records.append(dict(start=a, symbol=symbol, body=digest(code), refs=[
            [f['offset'], k, v] for f, (k, v) in fields
            if k == 'table' or v in (names[251], names[562], '_rjem_sdallocx')]))
    return dict(units=obj['units'], unit=unit, records=records)


def predict(image, rows, predictions, obj):
    for config in obj['builds']:
        vote, validator, outcome = config['records']
        for r, a in zip(config['records'], FAMILY, strict=True):
            require(a == r['start'] and r['body'] == digest(original(rows[a]))
                    and r['refs'][0][1:] == rows[a]['refers'][0], 'wrong local table')
        require([251, 'symbol', outcome['symbol']] in vote['refs'] and
                [562, 'symbol', validator['symbol']] in vote['refs'] and
                validator['refs'][1:] == [[72, 'symbol', '_rjem_sdallocx'],
                                          [78, 'symbol', outcome['symbol']]], 'wrong local graph')
    # Find all copies by fixed instruction bytes. Skip every relocation, even
    # the loads of the tables. Resolve those from .rodata independently.
    candidates = {}
    for a in FAMILY:
        r = rows[a]
        code = original(r)
        fixed = set(range(len(code)))
        for f in r['relocations']:
            fixed -= set(range(f['offset'], f['offset']+4))
        for b, end in image.ends.items():
            if 0x1400000 <= b < 0x2624460 and end-b == len(code):
                if all(image.at(b+j, 1) == code[j:j+1] for j in fixed):
                    candidates[b] = a
    ro, = [s for s in image.sections if s['name'] == '.rodata']
    first = {b+rows[a]['refers'][0][1][0]: b for b, a in candidates.items()}
    require(len(first) == len(candidates), 'duplicate first destination')
    pages = defaultdict(dict)
    for j, (disp,) in enumerate(struct.iter_unpack('<i', image.at(ro['address'], ro['size']))):
        p = ro['address']+4*j
        b = first.get(p+disp)
        if b is None:
            continue
        a = candidates[b]
        offsets = rows[a]['refers'][0][1]
        if all(image.at(p+4*i, 4) == struct.pack('<i', b+x-p) for i, x in enumerate(offsets)):
            page = pages[p >> 12]
            require(a not in page, 'ambiguous page')
            page[a] = [b, p]
    require(sum(map(len, pages.values())) == len(candidates) == 14, 'copy count')
    # The expected slot is predicted by the parent and sibling, independently
    # of the validator copy.
    sites = [s for s, x in predictions.items() if s[0] in (VOTE, OUTCOME)
             and x['basis'] == 'got' and any(f['offset'] == s[1] and w == ['symbol', '_rjem_sdallocx']
             for f, w in zip(rows[s[0]]['relocations'], rows[s[0]]['refers'], strict=True))]
    require({a for a, _ in sites} == {VOTE, OUTCOME}, 'missing sdallocx witnesses')
    got, = {predictions[s]['address'] for s in sites}
    checks = []
    for page in pages.values():
        if len(page) != 3:
            continue
        parent, child, nested = (page[a][0] for a in FAMILY)
        # Complete pages predict both edges to the same cleanup function.
        checks.append([(parent, 251, nested), (parent, 562, child),
                       (child, 72, got), (child, 78, nested)])
    require(len(checks) == 3, 'complete page count')
    for check in checks:
        for a, off, dest in check:
            require(image.operand(a, off) == dest, 'different edge')
    require(not any(0x1c5f5f0 in [x[0] for x in check] for check in checks), 'partial page accepted')
    alt = image.operand(0x1c5f5f0, 78)
    require(image.ends[alt]-alt != len(original(rows[OUTCOME])), 'negative copy')
    main, = [check for check in checks if check[0][0] == VOTE]
    require(main[1][2] == VALIDATOR and main[0][2] == OUTCOME, 'unexpected page')
    require(all((a, off) not in predictions for a, off, _ in main if off != 562), 'unexpected overlap')
    previous = predictions[VOTE, 562]
    require(previous['address'] == 0x21db7e0, 'prior peer result')
    for a, off, dest in main:
        predictions[a, off] = dict(basis='local_drop', address=dest)
    return dict(pages=pages, checks=checks, rejected=[0x1c5f5f0, alt, image.ends[alt]],
                overridden=previous, allocator_sites=sorted(sites))


if __name__ == '__main__':
    import argparse
    from pathlib import Path
    from extract import archive
    parser = argparse.ArgumentParser()
    parser.add_argument('directories', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    rows = archive()
    raw = encode(dict(target_sha256=rust.SHA, builds=[extract(p, rows) for p in args.directories]))
    path = HERE/'drops.json'
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'drop symbols changed')
    print(path.name, digest(raw))
