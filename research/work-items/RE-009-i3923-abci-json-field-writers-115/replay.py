"""RE-009 3923. Match pretty-printing JSON record writers of #115 with a serde_json build."""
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

PC32, PLT32, GOT = 2, 4, 9
# Writer in probe/src/main.rs, then its keys in order.
WRITERS = {
    'ExchangeOnly': ['exchange'],
    'Guarded': ['v', 'm', 'b'],
    'Guarded2': ['v', 'm', 'b'],
    'Tracker': ['o', 't'],
    'Opts': ['e', 'er'],
    'OptsIn': ['e', 'er'],
}
CALLS = [('serialize_key', r'13serialize_key17h'), ('serialize_entry', r'15serialize_entry17h'),
         ('reserve', r'21do_reserve_and_handle17h'), ('extend_from_slice', r'17extend_from_slice17h'),
         ('value', r'(9serialize|4each)17h')]
# GOT slot and, for functions in the image, the RELATIVE destination.
IMPORTS = {
    'memcpy': (0x64df508, None),
    'panic': (0x64df730, 0x1680e60),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'Error::syntax': (0x64e0b08, 0x5c54800),
}
IMPORT_NAMES = {'memcpy': r'^memcpy$', 'panic': r'9panicking5panic$',
                'panic_const_add_overflow': r'24panic_const_add_overflow$',
                'panic_const_sub_overflow': r'24panic_const_sub_overflow$',
                'Error::syntax': r'5error5Error6syntax17h'}
UNREACHABLE = b'internal error: entered unreachable code'


def named(table, name):
    hits = [k for k, pattern in (table.items() if isinstance(table, dict) else table)
            if re.search(pattern, name)]
    require(len(hits) == 1, 'unclassified symbol ' + name)
    return hits[0]


def constant(elf, symbol, addend, promoted):
    """A key or message is text. A panic location is its line and column."""
    if symbol['st_shndx'] == 'SHN_UNDEF':
        elf, symbol = promoted[symbol.name]
    section = elf.get_section(symbol['st_shndx'])
    at = symbol['st_value'] + addend + 4
    size = symbol['st_size'] if symbol['st_info']['type'] == 'STT_OBJECT' else section['sh_size'] - at
    data = section.data()[at:at + size]
    if section.name.startswith('.data.rel.ro'):
        require(len(data) == 24, 'location size')
        return {'role': 'location', 'line': list(struct.unpack('<II', data[16:]))}
    return {'role': 'text', 'text': data.decode()}


def extract(directory):
    models, files, promoted = {}, [], {}
    for path in sorted((Path(directory) / 'objects').glob('*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        symbols = elf.get_section_by_name('.symtab')
        if symbols:
            files.append((elf, symbols))
            for s in symbols.iter_symbols():
                if s.name.startswith('anon.') and s['st_shndx'] != 'SHN_UNDEF':
                    require(s.name not in promoted, 'promoted constant defined twice')
                    promoted[s.name] = (elf, s)
    for elf, symbols in files:
        for s in symbols.iter_symbols():
            hit = re.search(r'abci_json_fields\.\.(\w+).*9serialize17h', s.name)
            if s['st_info']['type'] != 'STT_FUNC' or not hit or hit[1] not in WRITERS:
                continue
            require(hit[1] not in models, 'duplicate writer')
            section = elf.get_section(s['st_shndx'])
            low, size = s['st_value'], s['st_size']
            fields, callees = [], {}
            for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
                if not low <= r['r_offset'] < low + size:
                    continue
                y = symbols.get_symbol(r['r_info_sym'])
                kind = r['r_info_type']
                field = dict(offset=r['r_offset'] - low, kind=kind, addend=r['r_addend'])
                if kind == PC32:
                    field.update(constant(elf, y, r['r_addend'], promoted))
                else:
                    require(kind in (PLT32, GOT) and r['r_addend'] == -4, 'relocation')
                    field['role'] = named(CALLS if kind == PLT32 else IMPORT_NAMES, y.name)
                    if kind == PLT32:
                        field['callee'] = callees.setdefault(y.name, len(callees))
                fields.append(field)
            fields.sort(key=lambda f: f['offset'])
            models[hit[1]] = dict(writer=hit[1], body=section.data()[low:low + size].hex(), fields=fields)
    require(set(models) == set(WRITERS), 'writers')
    return [models[w] for w in WRITERS]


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
        elif f['role'] == 'location':
            name, length, line, column = struct.unpack('<QQII', image.read(dest, 24, '.data.rel.ro'))
            path = image.read(image.relative[dest], length, '.rodata')
            if [line, column] != f['line'] or not path.endswith(b'/serde_json/src/ser.rs'):
                return None
        elif f['kind'] == GOT:
            slot, target = IMPORTS[f['role']]
            if dest != slot or image.relative.get(slot) != target:
                return None
        elif dest not in image.fdes or callees.setdefault(f['callee'], dest) != dest:
            return None
    require(len(set(callees.values())) == len(callees), 'merged callees')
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
                rows.append(dict(start=start, end=end, model=i, sha256=digest(code),
                                 raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
    rows.sort(key=lambda r: r['start'])
    require(len({r['start'] for r in rows}) == len(rows), 'ambiguous writer')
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
        texts = [f['text'] for f in m['fields'] if f['role'] == 'text']
        keys = [t for t in texts if t.encode() != UNREACHABLE and t != chr(10)]
        require(keys == WRITERS[m['writer']], 'keys')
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
        print(hex(r['start']), r['end'] - r['start'], m['writer'], WRITERS[m['writer']],
              'locations', sorted({tuple(f['line']) for f in m['fields'] if f['role'] == 'location'}))
