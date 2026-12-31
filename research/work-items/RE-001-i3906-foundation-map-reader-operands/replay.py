"""RE-001 #3906. Recover the JSON map reader operands missing from the five-component audit."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

AUDIT = HERE.with_name('RE-001-node115-five-operand-audit') / 'findings.tsv.xz'
SOURCES = ['RE-002-node115-elf-json-small-map'] + [
    f'RE-001-node115-foundation-small-map-json-wave{i}' for i in (2, 3, 4)]
# The audit also follows two compiled bodies to their other linked destinations.
COPIES = {0x37a1460: 0x37b5850, 0x374a000: 0x2795810}
COUNTS = (1463, 91, 12, 276)
EXPECTED = b'a map or a sequence of tuples'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(test, reason):
    if not test:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def plan():
    """Select every unrecorded Foundation field from these four origins, including copies."""
    batches = {}
    for wave, name in enumerate(SOURCES, 1):
        data = (HERE.with_name(name) / 'records.json').read_bytes()
        doc = json.loads(data)
        require(doc['target_sha256'] == uc.SHA256, 'source digest')
        rows = {r['start']: r for r in doc['records']}
        batches[name] = (wave, digest(data), rows, doc['models'])
    models, sites, seen = {}, [], set()
    with lzma.open(AUDIT, 'rt') as stream:
        for row in csv.DictReader(stream, delimiter='\t', quoting=csv.QUOTE_NONE):
            name = row['origin']
            if (row['component'] != 'foundation' or row['class'] != 'not recorded in the evidence'
                    or name not in batches):
                continue
            wave, _, rows, variants = batches[name]
            start, offset = int(row['window'], 16), int(row['field'].removeprefix('+'))
            require((start, offset) not in seen, 'duplicate audit site')
            seen.add((start, offset))
            record = rows[COPIES.get(start, start)]
            key = f"{wave}/{record['model']}"
            model = variants[record['model']]
            require(record['end'] - record['start'] == len(model['body'])//2, 'record extent')
            item = models.setdefault(key, dict(wave=wave, model=model, offsets=set()))
            item['offsets'].add(offset)
            addr = int(row['node content'].split()[0], 16)
            sites.append((start, offset, key, addr))
    require(tuple(sum(k.startswith(f'{i}/') for _, _, k, _ in sites) for i in range(1, 5)) == COUNTS,
            'audit counts')
    return models, sites, {name: batch[1] for name, batch in batches.items()}


class Units:
    """Resolve definitions inside one link, including data imported from sibling objects."""

    def __init__(self, path):
        self.objects = [uc.Object(f.read_bytes()) for f in sorted(path.glob('*.o'))]
        self.definitions = defaultdict(list)
        for obj in self.objects:
            for idx, (name, _, sec, _, _) in enumerate(obj.syms):
                if 0 < sec < len(obj.sh) and name:
                    self.definitions[obj.text(name)].append((obj, idx))

    def resolve(self, obj, idx, add):
        name, _, sec, value, _ = obj.syms[idx]
        if not sec:
            (obj, idx), = self.definitions[obj.text(name)]
            name, _, sec, value, _ = obj.syms[idx]
        require(0 < sec < len(obj.sh) and value+add >= 0, 'symbol extent')
        return obj, sec, value+add

    def literal(self, obj, idx, add, size):
        obj, sec, at = self.resolve(obj, idx, add)
        require(obj.section_name(sec).startswith('.rodata'), 'literal section')
        raw = obj.section(sec)[at:at+size]
        require(len(raw) == size and not obj.relocations(sec), 'literal extent')
        return raw.hex()

    def method(self, obj, idx, add):
        obj, sec, at = self.resolve(obj, idx, add)
        require(obj.section_name(sec).startswith('.text'), 'visitor method section')
        matches = [(pos, size) for _, s, pos, size in obj.functions() if sec == s and at == pos]
        require(matches == [(at, 25)], 'expecting symbol')
        body, fields = obj.body(sec, at, 25)
        require(list(fields) == [(14, 4)], 'expecting fields')
        kind, idx, add = obj.relocations(sec)[at+14]
        require(kind == 2, 'expecting PC32')
        return dict(code=body.hex(), text=self.literal(obj, idx, add+4, len(EXPECTED)))

    def operand(self, obj, sec, offset, field):
        kind, idx, add = obj.relocations(sec)[offset]
        require((kind, add) == (2, -4), 'reader PC32')
        if 'bytes' in field:
            return dict(literal=self.literal(obj, idx, 0, len(bytes.fromhex(field['bytes']))))
        obj, sec, at = self.resolve(obj, idx, 0)
        require(obj.section_name(sec).startswith('.data.rel.ro'), 'relro section')
        table = 'vtable' in field
        size, slot = (32, 24) if table else (24, 0)
        raw = obj.section(sec)[at:at+size]
        rels = [(pos-at, r) for pos, r in obj.relocations(sec).items() if at <= pos < at+size]
        require(len(raw) == size and len(rels) == 1 and rels[0][0] == slot, 'nested field')
        kind, idx, add = rels[0][1]
        require(kind == 1 and raw[slot:slot+8] == bytes(8), 'absolute relocation')
        if table:
            return dict(header=raw.hex(), method=self.method(obj, idx, add))
        length, = struct.unpack_from('<Q', raw, 8)
        return dict(header=raw.hex(), path=self.literal(obj, idx, add, length))


def extract(base, models):
    """Retain only full-symbol matches with the exact original ELF relocation list."""
    selected = {}
    for wave in range(1, 5):
        wanted = defaultdict(list)
        for key, item in models.items():
            if item['wave'] == wave:
                wanted[bytes.fromhex(item['model']['body'])].append(key)
        sizes = {len(b) for b in wanted}
        for variant in (['value', 'reference', 'value_split'] if wave == 4 else ['value', 'reference']):
            folder = base / ('buildmap' + (str(wave) if wave > 1 else '')) / variant / 'objects'
            units = Units(folder)
            require(units.objects, f'missing {folder}')
            for obj in units.objects:
                for names, sec, pos, size in obj.functions():
                    if size not in sizes or pos != 0 or obj.sh[sec][5] != size:
                        continue
                    body = obj.section(sec)
                    for key in wanted.get(body, []):
                        if key in selected:
                            continue
                        item = models[key]
                        fields = {f['offset']: f for f in item['model']['fields']}
                        actual = {p: (k, a) for p, (k, _, a) in obj.relocations(sec).items()}
                        if actual != {p: (f['kind'], f['addend']) for p, f in fields.items()}:
                            continue
                        entries = {str(p): units.operand(obj, sec, p, fields[p]) for p in sorted(item['offsets'])}
                        selected[key] = dict(variant=variant, symbol=names[0], sha256=digest(body), operands=entries)
    require(selected.keys() == models.keys(), f'missing rebuilt models {sorted(models.keys() - selected.keys())}')
    return selected


def pack(selected, sources):
    """Five distinct constants suffice. Preserve the origin of each reference separately."""
    constants = []
    records = {}
    for key, item in sorted(selected.items()):
        links = {}
        for p, content in item['operands'].items():
            if content not in constants:
                constants.append(content)
            links[p] = constants.index(content)
        records[key] = dict(item, operands=links)
    return dict(target_sha256=uc.SHA256, sources=sources, constants=constants, models=records)


def read(image, section, addr, size):
    begin = image._offset(section, addr)
    require(size > 0 and image._offset(section, addr+size-1) == begin+size-1, 'data extent')
    return image.data[begin:begin+size]


def displacement(code, start, offset):
    return start+offset+4+struct.unpack_from('<i', code, offset)[0]


def instructions(body):
    # The audited fields point to the last four bytes of a RIP-relative LEA.
    return {ins.address+ins.disp_offset for ins in MD.disasm(body, 0)
            if ins.mnemonic == 'lea' and ins.disp_size == 4 and ins.disp_offset+4 == ins.size
            and ins.operands[1].type == cs.x86.X86_OP_MEM and ins.operands[1].mem.base == cs.x86.X86_REG_RIP}


def reader(model, start, image):
    raw = bytes.fromhex(model['body'])
    code = image.body(start, len(raw))
    require(image.frame(start)['range'] == len(raw), 'reader FDE')
    fields = model['fields']
    require(all(f['kind'] in (2, 4, 9) for f in fields), 'field type')
    require(uc.same_code(raw, [(f['offset'], 4) for f in fields], code), 'reader code')
    return code, instructions(raw)


def content(obj, address, image):
    if 'literal' in obj:
        raw = bytes.fromhex(obj['literal'])
        require(raw == b'duplicate key' and read(image, '.rodata', address, len(raw)) == raw, 'duplicate key')
        return 'literal', '-'
    header = bytes.fromhex(obj['header'])
    method = 'method' in obj
    size, slot = (32, 24) if method else (24, 0)
    require(len(header) == size and read(image, '.data.rel.ro', address, size) == header, 'RELRO header')
    require([i for i in range(size) if address+i in image.slots] == [slot], 'dynamic pointer')
    dest = int(image.slots[address+slot], 16)
    if not method:
        length, line, column = struct.unpack_from('<QII', header, 8)
        path = bytes.fromhex(obj['path'])
        require(len(path) == length and read(image, '.rodata', dest, length) == path, 'source path')
        return f'{Path(path.decode()).name}:{line}:{column}', hex(dest)

    require(struct.unpack('<4Q', header) == (0, 0, 1, 0), 'zero-sized visitor layout')
    raw = bytes.fromhex(obj['method']['code'])
    code = image.body(dest, len(raw))
    require(len(raw) == image.frame(dest)['range'] == 25 and instructions(raw) == {14}
            and raw[14:18] == bytes(4) and uc.same_code(raw, [(14, 4)], code), 'visitor method')
    text = bytes.fromhex(obj['method']['text'])
    at = displacement(code, dest, 14)
    require(text == EXPECTED and code[18:23] == b'\xba'+struct.pack('<I', len(text))
            and read(image, '.rodata', at, len(text)) == text, 'visitor text')
    return 'visitor', hex(dest)


def compare(doc, models, sites, sources, image):
    require(doc['target_sha256'] == uc.SHA256 and doc['sources'] == sources, 'input digests')
    require(set(doc['models']) == set(models), 'model set')
    for key, item in models.items():
        saved = doc['models'][key]
        require(saved['sha256'] == digest(bytes.fromhex(item['model']['body'])), 'compiler body')
        require(set(saved['operands']) == set(map(str, item['offsets'])), 'field set')

    readers, checked, lines = {}, {}, ['start\toffset\tmodel\tconstant\taddress\tcontent\tpointer']
    for start, offset, key, addr in sites:
        model = models[key]['model']
        if start not in readers:
            readers[start] = (key, *reader(model, start, image))
        stored, code, leas = readers[start]
        field, = [f for f in model['fields'] if f['offset'] == offset]
        require(key == stored and offset in leas and field['kind'] == 2 and field['addend'] == -4
                and bytes.fromhex(model['body'])[offset:offset+4] == bytes(4), 'PC32 instruction')
        require(displacement(code, start, offset) == addr, 'linked destination')
        i = doc['models'][key]['operands'][str(offset)]
        require(type(i) is int and 0 <= i < len(doc['constants']), 'constant index')
        obj = doc['constants'][i]
        require((field.get('location') and 'path' in obj)
                or ('vtable' in field and 'method' in obj and field['methods'] == ['MapVisitor::fmt'])
                or ('bytes' in field and obj.get('literal') == field['bytes']), 'operand type')
        if addr not in checked:
            checked[addr] = (i, *content(obj, addr, image))
        previous, kind, pointer = checked[addr]
        require(i == previous, 'shared constant')
        lines.append(f'{start:#x}\t{offset}\t{key}\t{i}\t{addr:#x}\t{kind}\t{pointer}')
    require(len(readers) == 336 and len(checked) == 313 and len(models) == 103, 'coverage')
    require({i for i, _, _ in checked.values()} == set(range(len(doc['constants']))), 'unused record')
    return '\n'.join(lines)+'\n'


def negative(control, positive, models, sites, sources, image):
    """All compiled reader bodies must still match. Only the read.rs line may change."""
    require(control['target_sha256'] == uc.SHA256 and control['sources'] == sources
            and set(control['models']) == set(models), 'control inputs')
    changed = Counter()
    used = set()
    for start, offset, key, addr in sites:
        trial = control['models'][key]
        good = positive['models'][key]
        require(trial['sha256'] == good['sha256'] and trial['operands'].keys() == good['operands'].keys(),
                'control symbol')
        ix = trial['operands'][str(offset)]
        require(type(ix) is int and 0 <= ix < len(control['constants']), 'control constant')
        used.add(ix)
        value = control['constants'][ix]
        expected = positive['constants'][good['operands'][str(offset)]]
        if value == expected:
            continue
        require('path' in expected and bytes.fromhex(expected['path']).endswith(b'/read.rs')
                and value['path'] == expected['path'], 'control path')
        require(struct.unpack('<QQII', bytes.fromhex(expected['header'])) == (0, 60, 570, 9)
                and struct.unpack('<QQII', bytes.fromhex(value['header'])) == (0, 60, 597, 9),
                'control line')
        require(read(image, '.data.rel.ro', addr, 24) != bytes.fromhex(value['header']), 'control accepted')
        changed[addr] += 1
    require(used == set(range(len(control['constants']))), 'unused control')
    require(sum(changed.values()) == 335 and len(changed) == 5, 'control field count')
    return ', '.join(f'{a:#x} ({n})' for a, n in sorted(changed.items()))


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('--objects', type=Path)
    cli.add_argument('--write', action='store_true')
    cli.add_argument('--control', type=Path)
    args = cli.parse_args()
    require(not args.write or (args.objects and args.control), 'writing requires both builds')
    models, sites, sources = plan()
    path = HERE / 'objects.json'
    doc = pack(extract(args.objects, models), sources) if args.objects else json.loads(path.read_bytes())
    image = uc.load_target()
    text = compare(doc, models, sites, sources, image)
    ctrl = HERE / 'control.json'
    trial = (pack(extract(args.control, models), sources) if args.control else json.loads(ctrl.read_bytes()))
    differences = negative(trial, doc, models, sites, sources, image)
    for file, data in [(path, json.dumps(doc, indent=2)+'\n'), (HERE/'operands.tsv', text),
                       (ctrl, json.dumps(trial, indent=2)+'\n')]:
        if args.write:
            file.write_text(data)
        require(file.read_text() == data, file.name)
    print('Linux x86-64 node #115', uc.SHA256, flush=True)
    print('Rebuilt objects' if args.objects else 'Saved objects', len(models), 'models,',
          len({a for a, _, _, _ in sites}), 'readers,', len(sites), 'fields', flush=True)
    print('Equal by content', sorted(Counter(s.split('\t')[5] for s in text.splitlines()[1:]).items()), flush=True)
    print('Control read.rs:597:9 differs at', differences, flush=True)
    print('Ledger SHA-256', digest(text.encode()), flush=True)


if __name__ == '__main__':
    main()
