"""RE-009 3923. Derived Default of the staking per-user state behind LazyLock 0x64fd9f8 (0x3d1ea50)."""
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

PC32, PLT32, GOTPCREL = 2, 4, 9
KEYS = []
FIELD = r'user_state_default\.\.UserState\$u20\$as\$u20\$core\.\.default\.\.Default\$GT\$7default17h'
LABEL = ('staking derived Default of the per-user state {bool, u64, u64, NaiveDateTime 1970-01-01}: init fn of '
         'the LazyLock at 0x64fd9f8 that deleg_get_user_state 0x2c68e80 returns for unknown users')


def strip(name):
    return re.sub(r'[.]llvm[.][0-9]+$', '', name)


def extract(directory):
    """Every compiled instance of the writer, with its relocation fields."""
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
            rela = elf.get_section_by_name('.rela' + section.name)
            for r in (rela.iter_relocations() if rela else ()):
                if not low <= r['r_offset'] < low + size:
                    continue
                y = symbols.get_symbol(r['r_info_sym'])
                kind, addend = r['r_info_type'], r['r_addend']
                require(addend == -4 and kind in (PC32, PLT32, GOTPCREL), 'relocation kind')
                field = dict(offset=r['r_offset'] - low, kind=kind, addend=addend)
                target = y.name or elf.get_section(y['st_shndx']).name
                if kind == PC32 and y['st_shndx'] != 'SHN_UNDEF':
                    data = elf.get_section(y['st_shndx']).data()
                    if target.startswith('.rodata'):
                        field.update(role='text', text=data.decode())
                    else:
                        require(target.startswith('.data.rel.ro') and len(data) == 24, 'location')
                        field.update(role='location', line_col=data[16:24].hex())
                else:
                    field['role'] = strip(target)
                fields.append(field)
            fields.sort(key=lambda f: f['offset'])
            models.append(dict(writer='UserState::default', body=section.data()[low:low + size].hex(),
                               fields=fields))
    require(models, 'no writer compiled')
    return sorted(models, key=lambda m: (len(m['body']), m['body']))


def match(model, code, start, image):
    """Destinations of one FDE, or None if a byte outside the fields or an operand differs."""
    body = bytes.fromhex(model['body'])
    masked = {f['offset'] + i for f in model['fields'] for i in range(4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(body, code)) if i not in masked):
        return None
    edges, callees = [], {}
    for f in model['fields']:
        value, = struct.unpack_from('<i', code, f['offset'])
        dest = start + f['offset'] + value - f['addend']
        edges.append(dest)
        if f['role'] == 'text':
            if image.read(dest, len(f['text']), '.rodata') != f['text'].encode():
                return None
            continue
        if f['role'] == 'location':
            if image.read(dest + 16, 8, '.data.rel.ro').hex() != f['line_col']:
                return None
            continue
        if f['kind'] == GOTPCREL:
            image.read(dest, 8, '.got')
            dest = image.relative.get(dest)
        if dest not in image.fdes or callees.setdefault(f['role'], dest) != dest:
            return None
    if len(set(callees.values())) != len(callees):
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
            if edges is not None:
                rows.append(dict(start=start, end=end, model=i, sha256=digest(code), component='staking',
                                 label=LABEL, raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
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
        m = models[r['model']]
        require([f['text'] for f in m['fields'] if f['role'] == 'text'] == KEYS, 'keys')
        print(hex(r['start']), r['end'] - r['start'], 'model', r['model'], 'raw_equal', r['raw_equal'],
              ' '.join((f['text'] if f['role'] == 'text' else f['role'][:40]) + '=' + hex(e)
                       for f, e in zip(m['fields'], r['edges'])))
