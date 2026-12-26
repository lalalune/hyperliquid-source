"""Compare the writer's exact object symbol references with their #115 destinations."""
import argparse
import json
from pathlib import Path

from verify import BODY, DOC, HERE, START, END, frames, rb, require, digest, replay

LINKS = HERE / 'callees.json'
BUFFER = HERE / 'callees.bin'
EXTERNAL = {0x43bbb80, 0x43bc0c0, 0x6355830, 0x635de30, 0x63f0a50}


def from_build(folder, image, doc):
    """Resolve names before dropping any Rust symbol hashes. Never search by body size alone."""
    functions, data = {}, {}
    for path in sorted((folder / 'target' / rb.TRIPLE / 'release/deps').glob('alt_action_harness-*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        entries, objects = rb.read_object(path)
        data.update(objects)
        for name, body, fields in entries:
            functions.setdefault(name, []).append((body, fields))
    source, = [fields for name, copies in functions.items() for code, fields in copies
               if rb.short(name) == doc['records'][0]['symbol'] and code == BODY.read_bytes()]
    addresses = {offset: int(dest, 16) for offset, _, dest in doc['targets']}
    accepted = {}
    for field, (kind, symbol) in source:
        if field['kind'] not in (4, 9):
            continue
        address = addresses[field['offset']]
        require(kind == 'symbol', 'expected object symbol')
        if address in EXTERNAL:
            require(symbol not in functions, 'external destination has a definition')
            continue
        (code, fields), = functions[symbol]
        fields = [(f, data.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w) for f, w in fields]
        record = ((symbol, code, fields), 'symbol')
        require(accepted.setdefault(address, record) == record, 'inconsistent object reference')
    return rb.records(image, accepted, b'')


def check(image, doc, helpers, data, verbose=False):
    writer = doc['records'][0]
    observed = {}
    for field, referent, target in zip(writer['relocations'], writer['refers'], doc['targets'], strict=True):
        if referent[0] != 'symbol':
            continue
        start = int(target[2], 16)
        observed.setdefault(start, set()).add(referent[1])
    require(len(observed) == 14 and set(observed) - EXTERNAL == {r['start'] for r in helpers}
            and len(helpers) == 9, 'destination set')
    for r in helpers:
        start, end, at = r['start'], r['end'], r['source_offset']
        require(observed[start] == {r['symbol']} and image.ends.get(start) == end, 'callee or extent')
        code = data[at:at + end - start]
        require(len(code) == end - start and digest(code) == r['source_body_sha256'], 'callee bytes')
        fields = r['relocations']
        target = image.body(start)
        require(rb.compare(code, target, fields)['relocation_qualified'], 'callee code mismatch')
        checked = 0
        for f, w in zip(fields, r['refers'], strict=True):
            result = rb.refers(image, start, f['offset'], w)
            require(result is not False, 'callee literal or table')
            checked += result is True
        if verbose:
            raw = sum(a == b for a, b in zip(code, target))
            print(hex(start), len(code), raw, len(fields), checked, digest(code))
    if verbose:
        print('address only', *map(hex, sorted(EXTERNAL)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = frames.close.Node()
    image = rb.Image(node.data)
    doc = json.loads(DOC.read_text())
    replay(image, node, doc, BODY.read_bytes())
    print('node #115', rb.SHA, hex(START), hex(END))
    require(not args.write or args.build, '--write needs --build')
    if args.build:
        rows, blob = from_build(args.build, image, doc)
        check(image, doc, rows, blob)
        if args.write:
            LINKS.write_text(json.dumps(rows, indent=1) + '\n')
            BUFFER.write_bytes(blob)
        require(rows == json.loads(LINKS.read_text()) and blob == BUFFER.read_bytes(), 'rebuild changed')
    rows, blob = json.loads(LINKS.read_text()), BUFFER.read_bytes()
    print('address bytes raw_equal fields checked_literals_or_tables object_sha256')
    check(image, doc, rows, blob, True)
    for row in rows:
        position = row['source_offset'] + next(i for i in range(row['end'] - row['start']) if
            all(not f['offset'] <= i < f['offset'] + f['width'] for f in row['relocations']))
        bad = bytearray(blob)
        bad[position] ^= 1
        at = row['source_offset']
        changed = dict(row, source_body_sha256=digest(bad[at:at + row['end'] - row['start']]))
        try:
            check(image, doc, [changed if r is row else r for r in rows], bad)
        except ValueError:
            continue
        raise ValueError('changed callee accepted')
    print('9 callee bodies compared, 9 changed instructions rejected')


if __name__ == '__main__':
    main()
