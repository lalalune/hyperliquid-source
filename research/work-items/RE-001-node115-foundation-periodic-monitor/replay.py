"""RE-001 #3906. Preserve the periodic monitor near match without registering it."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

SUP = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-supervision/verify.py'))
SPECS = {
    'outer': (0x15d5b00, 'production8periodic28_'),
    'timer': (0x15d5cb0, 'scheduled4wait28_'),
    'wait_drop': (0x15df2a0, 'scheduled..wait'),
}


def read(im, address, size):
    offset = im.offset(address)
    return bytes(im.blob[offset:offset + size])


def symbol(build, name, section):
    if name == section and section.startswith('.text.'):
        return name.removeprefix('.text.')
    return SUP['symbol'](build, name, section)


def extract(directory):
    index, _ = SUP['functions'](directory)
    objects, bodies = {}, bytearray()
    for key, (address, part) in SPECS.items():
        hits = [(n, b, s) for n, items in index.items() if part in n
                for b, s in items if key != 'wait_drop' or 'drop_in_place' in n]
        require(len(hits) == 1, f'{key} symbol count')
        name, build, section = hits[0]
        body = bytes(build.data[section])
        relocations = []
        for offset, kind, addend, (n, s, _) in build.operands(section):
            relocations.append(dict(offset=offset, width=4, kind=kind, addend=addend,
                                    symbol=symbol(build, n, s)))
        objects[key] = dict(symbol=name, source_offset=len(bodies), source_size=len(body),
                            source_body_sha256=digest(body), relocations=relocations)
        bodies.extend(body)
    return objects, bytes(bodies)


def outer_prefix(source, target, relocations):
    """An unequal-extent diagnostic, deliberately not a qualified comparison."""
    masked = {p + i for row in relocations for p in [row['offset']] for i in range(4)
              if p + i < len(target)}
    differences = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    return dict(source_size=len(source), target_size=len(target),
                raw_prefix_equal_bytes=len(target) - len(differences),
                masked_prefix_relocation_bytes=len(masked),
                non_relocation_prefix_differences=len(set(differences) - masked),
                raw_prefix_difference_offsets=differences,
                relocation_qualified=False)


def target_references(im, address, target, relocations):
    references = []
    for row in relocations:
        p = row['offset']
        require(p + 4 <= len(target), 'relocation outside target extent')
        destination = address + p + 4 + struct.unpack_from('<i', target, p)[0]
        item = dict(offset=p, kind=row['kind'], symbol=row['symbol'],
                    target_destination=destination)
        if row['kind'] == 9:
            item['target_resolved'] = im.relative().get(destination)
        references.append(item)
    return references


def verify_body(source, target, relocations):
    for row in relocations:
        p = row['offset']
        require(source[p:p + 4] == bytes(4), 'nonzero object relocation field')
    result = compare(source, target, relocations)
    require(result['relocation_qualified'], 'non-relocation difference')
    return result


def replay(objects, bodies):
    im = load_image()
    require(im and SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'target identity')
    records = []
    for key, (address, _) in SPECS.items():
        obj = objects[key]
        start = obj['source_offset']
        body = bodies[start:start + obj['source_size']]
        require(len(body) == obj['source_size'] and digest(body) == obj['source_body_sha256'],
                f'{key} source digest')
        end = im.exact_fde(address)[1]
        target = read(im, address, end - address)
        row = dict(name=key, start=address, end=end, symbol=obj['symbol'],
                   source_offset=start, source_size=len(body),
                   source_body_sha256=digest(body), target_body_sha256=digest(target),
                   target_hex=target.hex(), relocations=obj['relocations'], references=[])
        if key == 'outer':
            require(len(body) == 469 and len(target) == 430, 'outer negative-control extents')
            row.update(matched=False, comparison=outer_prefix(body, target, obj['relocations']))
        else:
            row.update(matched=True, comparison=verify_body(body, target, obj['relocations']),
                       references=target_references(im, address, target, obj['relocations']))
        records.append(row)
    return dict(target_sha256=SHA256, registered=False, objects=objects, records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('builds', nargs='*', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    proof_path, body_path = HERE / 'records.json', HERE / 'bodies.bin'
    if args.builds:
        objects, bodies = extract(args.builds[0])
        for directory in args.builds[1:]:
            require(extract(directory) == (objects, bodies), 'unstable build')
    else:
        require(not args.write, 'regeneration requires a build')
        proof = json.loads(proof_path.read_bytes())
        objects, bodies = proof['objects'], body_path.read_bytes()
    result = replay(objects, bodies)
    if args.write:
        proof_path.write_text(json.dumps(result, indent=2) + '\n', encoding="utf-8")
        body_path.write_bytes(bodies)
    require(body_path.read_bytes() == bodies and result == json.loads(proof_path.read_bytes()),
            'packet drift')
    print(SHA256, 'builds', len(args.builds), 'registered', result['registered'])
    for row in result['records']:
        comparison = row['comparison']
        print(row['name'], hex(row['start']), row['source_size'], row['end'] - row['start'],
              'matched', row['matched'],
              'non-relocation', comparison.get('equal_non_relocation_bytes', 'unmatched'))


if __name__ == '__main__':
    main()
