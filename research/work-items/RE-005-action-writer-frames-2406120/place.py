"""Replay the other literal-backed serializers with plain zR frames in this lane."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-unwind-2407270'))
import frames
from frames import links, rust, require, digest, compare

EARLY = {0x23bd710, 0x23cb720, 0x23cc770, 0x23cca40, 0x2406120, 0x2415ec0, 0x241b6b0}
LATE = {0x25e2390, 0x25e2880, 0x25e2cf0, 0x25e4490, 0x25e5460}
MEASURED = EARLY | LATE
PEERS = set(links.ROWS)
links.ROWS.update({r['start']: r for r in links.ARCHIVE if r['start'] in MEASURED})
links.BUILDS = [('DEFAULT6', '', 6), ('INLINE4', 'inline-maps', 4), ('INLINE7', 'inline-maps', 7)]


def extract(dirs):
    """Recover symbol alternatives in each RE-010 build without linking the node."""
    out = {}
    for (cfg, _, _), directory in zip(links.BUILDS, dirs, strict=True):
        require(directory.name == cfg, 'build order')
        functions, shared = {}, {}
        for path in sorted(directory.glob(rust.TRIPLE + '/release/deps/*.o')):
            if path.read_bytes()[:4] != b'\x7fELF':
                continue
            found, data = rust.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if rust.CRATE in name and 'erialize' in name:
                    functions.setdefault((name, body), fields)
        resolved = [(n, b, [(f, shared.get(v, (k, v)) if k == 'symbol' and f['kind'] == 2 else (k, v))
                            for f, (k, v) in fields]) for (n, b), fields in functions.items()]
        links.extract(cfg, sorted(resolved, key=lambda x: (rust.short(x[0]), x[1], x[0])), out)
    return out


def predict(image, options, held, witnesses):
    links.WITNESSES = witnesses
    require(not witnesses & held, 'self witness')
    first = links.predict(image, options, sorted(held))
    text = next(s for s in image.sections if s['name'] == '.text')
    pristine = image.data
    damaged = bytearray(pristine)
    for va in held:
        pos = text['offset'] + va - text['address']
        size = image.ends[va] - va
        damaged[pos:pos + size] = b'\xff' * size
    image.data = bytes(damaged)
    require(links.predict(image, options, sorted(held)) == first, 'read held writer')
    image.data = pristine
    # A local page hit is insufficient for the second pool. Only direct
    # witnesses or globally unique byte strings are used in this group.
    if held <= LATE:
        ro = next(s for s in image.sections if s['name'] == '.rodata')
        pool = image.at(ro['address'], ro['size'])
        for a in held:
            for item, (kind, value) in zip(first[a], links.ROWS[a]['refers'], strict=True):
                if kind == 'bytes' and not item[1] and item[0] is not None:
                    literal = bytes.fromhex(value)
                    pos = pool.find(literal)
                    if pos < 0 or pool.find(literal, pos + 1) >= 0:
                        item[0] = None
    return first


def measure(symbols, objects):
    image = rust.Image(rust.NODE.read_bytes())
    options = {int(k): v for k, v in symbols.items()}
    require(MEASURED <= options.keys() and not MEASURED & rust.reused(links.ARCHIVE), 'missing or reused')
    plans = predict(image, options, EARLY, PEERS)
    for va in sorted(LATE):
        plans.update(predict(image, options, {va}, LATE - {va}))
    unwind = frames.check(objects)
    require(set(unwind['summary'].pop('unresolved')) == PEERS, 'wrong frames')
    records, data, counts = [], bytearray(), Counter()
    for frame in unwind['records']:
        a = frame['start']
        r = links.ROWS[a]
        original = links.original(r)
        target = image.body(a)
        before = compare(original, target, r['relocations'])
        require(before['relocation_qualified'] and r['basis'] == 'literals', 'wrong unlinked input')
        linked = bytearray(original)
        pending, fields = [], []
        for f, ref, (dest, sites) in zip(r['relocations'], r['refers'], plans[a], strict=True):
            off = f['offset']
            require(linked[off:off+4] == bytes(4) and f['width'] == 4 and f['addend'] == -4,
                    'unexpected object field')
            actual = image.operand(a, off)
            require(f['kind'] != 4 or actual in image.ends, 'not FDE start')
            if dest is None:
                pending.append(f)
            else:
                require(dest == actual, f'refuted {a:#x}+{off} -> {dest:#x} vs {actual:#x}')
                struct.pack_into('<i', linked, off, dest - a - off - 4)
                require(struct.pack('<i', dest - a - off - 3) != target[off:off+4], 'shift survived')
                counts[{2: ref[0], 4: 'PLT32', 9: 'GOTPCREL'}[f['kind']]] += 1
            fields.append(dict(offset=off, actual=actual, predicted=dest, peers=sites))
        after = compare(linked, target, pending)
        require(after['relocation_qualified'] and before['raw_equal_bytes'] < after['raw_equal_bytes'],
                'no improvement')
        require(not compare(bytes([linked[0] ^ 1]) + linked[1:], target, pending)['relocation_qualified'],
                'opcode mutation survived')
        records.append(dict(**frame, symbol=r['symbol'], before=before, after=after, fields=fields,
                            relocations=pending, source_offset=len(data), source_body_sha256=digest(linked),
                            target_body_sha256=digest(target), unlinked_sha256=digest(original)))
        data.extend(linked)
    summary = dict(**unwind['summary'], placed=dict(counts), shifts_rejected=sum(counts.values()),
                   residual=sum(len(r['relocations']) for r in records), mutations_rejected=len(records),
                   raw_text=sum(r['after']['raw_equal'] for r in records),
                   equal_bytes=[sum(r[k]['raw_equal_bytes'] for r in records) for k in ('before', 'after')])
    return dict(target_sha256=rust.SHA, summary=summary, cies=unwind['cies'], records=records), bytes(data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--build', type=Path)
    source.add_argument('--objects', type=Path, nargs=len(links.BUILDS))
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    dirs = args.objects
    if args.build:
        built = links.compile_sources(args.build)
        dirs = [args.build / cfg for cfg, _, _ in links.BUILDS]
    symbols = extract(dirs) if dirs else json.loads((HERE / 'symbols.json').read_bytes())
    if args.build:
        require(built == symbols, 'extraction mismatch')
    frames.SYMS = {k: v for k, v in symbols.items() if int(k) in MEASURED}
    objects = frames.collect(dirs) if dirs else json.loads((HERE / 'objects.json').read_bytes())
    doc, buf = measure(symbols, objects)
    for name, payload in [('symbols.json', links.encode(symbols)), ('objects.json', links.encode(objects)),
                          ('comparison.json', links.encode(doc)), ('placed.bin', buf)]:
        path = HERE / name
        if args.write:
            require(dirs, 'need Rust objects')
            path.write_bytes(payload)
        require(path.read_bytes() == payload, 'changed ' + name)
        print(name, digest(payload))
    print(rust.SHA, json.dumps(doc['summary'], sort_keys=True))
