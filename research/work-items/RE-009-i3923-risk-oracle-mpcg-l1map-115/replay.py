"""RE-009 3923. Clearinghouse oracle field mpcg: rmp_serde Compound::serialize_field for an L1Map."""
from pathlib import Path
import argparse
import importlib.util
import io
import json
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'root_visitors', HERE.parent / 'RE-002-node115-elf-root-visitors/replay.py')
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
require, digest = visitors.require, visitors.digest

PC32, PLT32 = 2, 4
KEY = 'mpcg'
CALLS = [('write_str', r'3rmp6encode3str9write_str17h'), ('collect_map', r'11collect_map17h')]
FIELD = r'SerializeStruct\$GT\$15serialize_field17h'


def named(name):
    hits = [k for k, pattern in CALLS if re.search(pattern, name)]
    require(len(hits) == 1, 'unclassified symbol ' + name)
    return hits[0]


def extract(directory):
    models = []
    for path in sorted((Path(directory) / 'objects').glob('*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        symbols = elf.get_section_by_name('.symtab')
        if not symbols:
            continue
        for s in symbols.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or not re.search(FIELD, s.name):
                continue
            section = elf.get_section(s['st_shndx'])
            low, size = s['st_value'], s['st_size']
            fields = []
            for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
                if not low <= r['r_offset'] < low + size:
                    continue
                y = symbols.get_symbol(r['r_info_sym'])
                field = dict(offset=r['r_offset'] - low, kind=r['r_info_type'], addend=r['r_addend'])
                if field['kind'] == PC32:
                    data = elf.get_section(y['st_shndx']).data()
                    at = y['st_value'] + r['r_addend'] + 4
                    field.update(role='text', text=data[at:at + len(KEY)].decode())
                else:
                    require(field['kind'] == PLT32 and r['r_addend'] == -4, 'relocation')
                    field['role'] = named(y.name)
                fields.append(field)
            fields.sort(key=lambda f: f['offset'])
            models.append(dict(writer='Mpcg', body=section.data()[low:low + size].hex(), fields=fields))
    require(len(models) == 1, 'one field writer')
    return models


def match(model, code, start, image):
    """Destinations of one FDE, or None if a byte outside the fields or an operand differs."""
    body = bytes.fromhex(model['body'])
    masked = {f['offset'] + i for f in model['fields'] for i in range(4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(body, code)) if i not in masked):
        return None
    edges = []
    for f in model['fields']:
        value, = struct.unpack_from('<i', code, f['offset'])
        dest = start + f['offset'] + value - f['addend']
        edges.append(dest)
        if f['role'] == 'text':
            if image.read(dest, len(f['text']), '.rodata') != f['text'].encode():
                return None
        elif dest not in image.fdes:
            return None
    return edges


def replay(models):
    image = visitors.Image()
    rows = []
    for i, model in enumerate(models):
        body = bytes.fromhex(model['body'])
        for start, end in sorted(image.fdes.items()):
            if end - start != len(body):
                continue
            code = image.read(start, end - start, '.text')
            edges = match(model, code, start, image)
            if edges:
                rows.append(dict(start=start, end=end, model=i, sha256=digest(code), component='risk',
                                 label='Clearinghouse oracle field mpcg: rmp_serde Compound::serialize_field '
                                       'for L1Map<u64, 40-byte value>',
                                 raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
    rows.sort(key=lambda r: r['start'])
    return dict(target_sha256=visitors.SHA, models=models, records=rows)


def image_of(models):
    return b''.join(bytes.fromhex(m['body']) for m in models)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs='*', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    records, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.builds:
        models = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == models, 'object drift')
    else:
        models = json.loads(records.read_bytes())['models']
    for m in models:
        require([f['text'] for f in m['fields'] if f['role'] == 'text'] == [KEY], 'key')
    proof = replay(models)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                'two builds required')
        records.write_text(json.dumps(proof, separators=(',', ':')) + chr(10), encoding="utf-8")
        bodies.write_bytes(image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(models), 'packet drift')
    rows = proof['records']
    print(HERE.name, visitors.SHA, 'builds', len(args.builds))
    print('models', len(models), 'matches', len(rows), 'bytes', sum(r['end'] - r['start'] for r in rows),
          'relocation', sum(4 * len(models[r['model']]['fields']) for r in rows),
          'raw equal', sum(r['raw_equal'] for r in rows))
    for r in rows:
        print(hex(r['start']), r['end'] - r['start'], 'raw_equal', r['raw_equal'],
              'key', KEY, 'write_str', hex(r['edges'][1]), 'collect_map', hex(r['edges'][2]))
