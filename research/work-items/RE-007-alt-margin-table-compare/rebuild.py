"""Rebuild the margin-table leverage comparison loops and compare them with #115.

Without arguments: replay bodies.bin against the target and print comparison.json.
--build recompiles the harness first; --write stores the results and registers them.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER = 0x38b5600
SEARCH, SETNE = 0x34, b'\x0f\x95\xc0'
# First calls of the two `any` searches in 0x38b5600, in source order: a > b, then a < b.
# The only source difference between the two bodies is this branch, ja or jb.
WINDOWS = [('a > b', 0x37c1b60, 0x38b5831, b'\x0f\x87'), ('a < b', 0x37c0890, 0x38b58fe, b'\x0f\x82')]
UNWRAP = 0x64df830


def rows(data):
    return struct.iter_unpack('<QQq', data)


def functions(path):
    """Yield (name, body, relocations with symbol names) of every function in an ELF object."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: data[s['offset']:s['offset'] + s['size']]
    by_name = {s['name']: s for s in table}
    strings, symbols = part(by_name['.strtab']), []
    for name, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(by_name['.symtab'])):
        text = strings[name:strings.index(b'\0', name)].decode()
        symbols.append((text or (table[shndx]['name'] if shndx < len(table) else ''), info & 15, shndx, value, size))
    for name, kind, shndx, value, size in symbols:
        if kind != 2 or not 0 < shndx < len(table):
            continue
        section = table[shndx]
        relocations = by_name.get('.rela' + section['name'])
        fields = [dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend, symbol=symbols[info >> 32][0])
                  for at, info, addend in rows(part(relocations) if relocations else b'') if value <= at < value + size]
        yield name, part(section)[value:value + size], sorted(fields, key=lambda f: f['offset'])


def build(target):
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml')], check=True, env=environment)
    found = collections.defaultdict(set)
    for path in target.glob('release/deps/*.o'):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name, body, fields in functions(path):
            if 'iter..adapters..map..Map' in name and '8try_fold' in name:
                short = [dict(f, symbol=f['symbol'].split('17h')[0]) for f in fields]
                # The first half of the chain reloads the captured table in the loop.
                if body[0xac:0xb0] == bytes.fromhex('488b4b48'):
                    found[body[SEARCH:SEARCH + 2]].add((body, json.dumps(short)))
    result = []
    for _, _, _, opcode in WINDOWS:
        (body, fields), = found[opcode]
        result.append((body, json.loads(fields)))
    return result


def measure(built, image):
    require(digest(image) == SHA, 'wrong target')
    table = {s['name']: s for s in sections(image)}

    def at(va, size):
        s, = [s for s in table.values() if s['address'] and s['type'] != 8 and s['address'] <= va < s['address'] + s['size']]
        start = s['offset'] + va - s['address']
        return image[start:start + size]

    relative = {a: addend for a, kind, addend in rows(at(table['.rela.dyn']['address'], table['.rela.dyn']['size'])) if kind == 8}
    fdes = {r['start']: r['end'] for r in eh_frame_records(image)[1]}
    records = []
    for (label, start, call, opcode), (body, fields) in zip(WINDOWS, built, strict=True):
        target = at(start, fdes[start] - start)
        require(at(call, 1) == b'\xe8' and call + 5 + struct.unpack('<i', at(call + 1, 4))[0] == start, 'caller')
        plain = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend')} for f in fields]
        result = compare(body, target, plain)
        require(result['relocation_qualified'], label)
        linked = []
        for field in fields:
            place = field['offset']
            value = start + place + 4 + struct.unpack_from('<i', target, place)[0]
            seen = {'offset': place, 'symbol': field['symbol'], 'target': value}
            if field['kind'] == 2:
                size, line, column = struct.unpack('<QII', at(value + 8, 16))
                seen['location'] = f'{at(relative[value], size).decode()}:{line}:{column}'
            elif field['kind'] == 9:
                require(value == UNWRAP, 'panic slot')
            else:
                require(value in fdes, 'direct callee')
            linked.append(seen)
        require([s.get('location', '').split('/')[-1] for s in linked if 'location' in s]
                == ['navigate.rs:94:52', 'navigate.rs:95:51', 'margin_table.rs:145:105'], 'panic locations')
        records.append(dict(label=label, start=start, end=fdes[start], target_sha256=digest(target),
                            source_offset=sum(r['end'] - r['start'] for r in records), source_body_sha256=digest(body),
                            raw_equal=sum(a == b for a, b in zip(body, target)),
                            relocations=plain, linked=linked))
    return dict(target_sha256=SHA, caller=CALLER, records=records)


def window(record):
    i, start = WINDOWS.index(next(w for w in WINDOWS if w[1] == record['start'])), record['start']
    evidence = f'{REL}/comparison.json'
    return dict(id=f'node115-alt-margin-compare-{start:x}',
                label=f'Margin table leverage comparison, search for {record["label"]} (own tiers)',
                component='risk', target='node115', start=start, end=record['end'],
                target_body_sha256=record['target_sha256'],
                source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=record['source_offset'],
                            body_sha256=record['source_body_sha256']),
                source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO symbol, caller 0x38b5600 and three panic locations verified',
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations']))


def register(document):
    path = ROOT / 'research/byte-windows/fp-risk.json'
    shard = json.loads(path.read_text(encoding="utf-8"))
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    shard['windows'] += [window(record) for record in document['records']]
    path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")


def replay():
    document, data = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()
    built, offset = [], 0
    for record in document['records']:
        size = record['end'] - record['start']
        names = {s['offset']: s['symbol'] for s in record['linked']}
        built.append((data[offset:offset + size], [dict(f, symbol=names[f['offset']]) for f in record['relocations']]))
        offset += size
    require(offset == len(data), 'body file size')
    return built


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='TARGET_DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    built = build(args.build) if args.build else replay()
    document = measure(built, NODE.read_bytes())
    text = json.dumps(document, indent=1) + '\n'
    if args.write:
        (HERE / 'bodies.bin').write_bytes(b''.join(b for b, _ in built))
        (HERE / 'comparison.json').write_text(text, encoding="utf-8")
        register(document)
    else:
        require((HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'stored comparison differs')
    print(text, end='')


if __name__ == '__main__':
    main()
