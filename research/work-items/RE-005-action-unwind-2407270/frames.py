"""RE-005 #3912: compare object unwind records for Action payloads with node 115."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-payload-links-24064f0'))
import links
from links import compare, digest, require, rust

SYMS = json.loads((links.HERE / 'symbols.json').read_bytes())


def word(data, pos):
    return struct.unpack_from('<I', data, pos)[0]


def record(data, pos):
    size = 4 + word(data, pos)
    require(0 <= pos and 8 <= size <= len(data) - pos, 'invalid record')
    return data[pos:pos + size]


def extract(directory, build):
    """Follow .rela.eh_frame PC32 references to single-function .text sections."""
    needed = {(name, links.ROWS[int(va)]['source_body_sha256']): int(va)
              for va, options in SYMS.items() for cfg, name, _ in options if cfg == build}
    for path in sorted(directory.glob(rust.TRIPLE + '/release/deps/*.o')):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF') or rust.CRATE.encode() not in data:
            continue
        table = rust.sections(data)
        parts = {s['name']: data[s['offset']:s['offset'] + s['size']] for s in table if s['type'] != 8}
        if '.rela.eh_frame' not in parts:
            continue
        symbols = list(struct.iter_unpack('<IBBHQQ', parts['.symtab']))
        functions = defaultdict(list)
        strings = parts['.strtab']
        for idx, info, _, section, value, size in symbols:
            if info & 15 == 2 and section and value == 0:
                functions[section].append((strings[idx:strings.index(b'\0', idx)].decode(), size))
        frames = parts['.eh_frame']
        for at, info, addend in rust.rows(parts['.rela.eh_frame']):
            _, kind, _, section, value, _ = symbols[info >> 32]
            if section not in functions:
                continue
            text = parts[table[section]['name']]
            for name, size in functions[section]:
                va = needed.get((name, digest(text)))
                if va is None:
                    continue
                require(size == len(text) and text == links.original(links.ROWS[va]), 'wrong function')
                require(kind & 15 == 3 and info & 0xffffffff == 2 and value == addend == 0,
                        'expected PC32 + 0 against section')
                off = at - 8
                fde = record(frames, off)
                cie_off = off + 4 - word(fde, 4)
                cie = record(frames, cie_off)
                require(word(cie, 4) == word(fde, 8) == 0 and word(fde, 12) == size, 'bad object range')
                yield dict(start=va, build=build, symbol=name, object=path.name, sha256=digest(data),
                           fde_offset=off, cie_offset=cie_off, fde=fde.hex(), cie=cie.hex())


def collect(dirs):
    rows = [row for (build, _, _), directory in zip(links.BUILDS, dirs, strict=True)
            for row in extract(directory, build)]
    expected = {(int(va), build, name) for va, options in SYMS.items() for build, name, _ in options}
    seen = {(r['start'], r['build'], r['symbol']) for r in rows}
    require(seen == expected, f'missing {len(expected - seen)} alternatives')
    return rows


def place(row, fde_va, cie_va, start):
    """Resolve the backwards CIE reference and signed pcrel sdata4 start."""
    body = bytearray.fromhex(row['fde'])
    require(word(body, 4) == row['fde_offset'] + 4 - row['cie_offset'] and word(body, 8) == 0,
            'unexpected input pointers')
    struct.pack_into('<Ii', body, 4, fde_va + 4 - cie_va, start - fde_va - 8)
    return bytes(body)


def check(rows):
    image = rust.Image(rust.NODE.read_bytes())
    frame = next(s for s in image.sections if s['name'] == '.eh_frame')
    raw = image.at(frame['address'], frame['size'])
    targets = defaultdict(list)
    for entry in rust.eh_frame_records(image.data)[1]:
        targets[entry['start']].append(entry)
    seen = defaultdict(list)
    for i, row in enumerate(rows):
        seen[row['start']].append(i)
    require(set(seen) == set(map(int, SYMS)), 'missing or extra writer')
    require(not (set(seen) & rust.reused(links.ARCHIVE)), 'reused writer')
    results = []
    cies = {}
    for start, indices in sorted(seen.items()):
        target, = targets[start]
        va, cie = target['fde'], target['cie']
        ref = links.ROWS[start]
        require(target['end'] == ref['end'] and target['lsda'] is None, 'unexpected extent or LSDA')
        require(compare(links.original(ref), image.body(start), ref['relocations'])['relocation_qualified'],
                'text mismatch')
        for field, what in zip(ref['relocations'], ref['refers'], strict=True):
            require(rust.refers(image, start, field['offset'], what) is not False, 'literal mismatch')
        expected = record(raw, va - frame['address'])
        cies[hex(cie)] = record(raw, cie - frame['address']).hex()
        for i in indices:
            obj = rows[i]
            require(obj['cie'] == cies[hex(cie)] == '1400000000000000017a5200017810011b0c070890010000',
                    'unexpected zR CIE')
            linked = place(obj, va, cie, start)
            require(linked == expected and linked[16] == 0 and word(linked, 12) == ref['end'] - start,
                    'linked FDE mismatch')
            require(place(obj, va, cie, start + 1) != expected and
                    place(obj, va, cie + 4, start) != expected, 'pointer corruption survived')
            for pos in (12, 17):
                changed = bytearray(linked)
                changed[pos] ^= 1
                require(changed != expected, 'range or instruction corruption survived')
        results.append(dict(**target, objects=indices, raw_target=expected.hex(),
                            unplaced_differences=sorted({j for i in indices for j, (x, y) in
                                enumerate(zip(bytes.fromhex(rows[i]['fde']), expected, strict=True)) if x != y})))
    summary = dict(writers=len(results), text_bytes=sum(r['end'] - r['start'] for r in results),
                   alternatives=len(rows), fde_bytes=sum(len(r['raw_target']) // 2 for r in results),
                   raw_equal_after_placement=len(results), negative_controls=4 * len(rows),
                   distinct_cies=len(cies), unresolved=sorted(links.ROWS.keys() - seen.keys()))
    return dict(target_sha256=rust.SHA, summary=summary, cies=cies, records=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', nargs=2, type=Path, metavar=('DEFAULT24', 'DEFAULT6'))
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    src = HERE / 'objects.json'
    rows = collect(args.objects) if args.objects else json.loads(src.read_bytes())
    result = check(rows)
    for path, data in [(src, rows), (HERE / 'comparison.json', result)]:
        if args.write:
            require(args.objects, 'writing requires object files')
            path.write_bytes(links.encode(data))
        else:
            require(path.read_bytes() == links.encode(data), 'changed ' + path.name)
    print(rust.SHA, json.dumps(result['summary'], sort_keys=True))
