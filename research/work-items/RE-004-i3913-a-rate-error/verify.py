"""RE-004 #3913. FeeRateMapSerde rejection of an unsigned byte."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = HERE.parent / 'RE-004-i3913-a-rate-map/rebuild.py'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x36a54a0
FIELDS = [(43, 2, 0x64676a0), (65, 9, 0x64dfed0), (87, 2, 0x452a050),
          (99, 2, 0x44f07a), (109, 4, 0x3046740)]
# Referenced external formatting code is dependency evidence only.
NATIVE = [START, 0x64676a0, 0x5c4f380, 0x452a050, 0x44f07a, 0x3046740, 0x36cd3f0, 0x79cd41]
SIZES = [150, 32, 705, 16, 30, 154, 25, 28]


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, message):
    if not ok:
        raise ValueError(message)


def extract(folder):
    # Index just the definitions we may follow. Parse each selected section
    # and its relocation records from the original relocatable ELF.
    definitions = {}
    for obj in sorted(folder.glob('alt_state_decode_bin*.rcgu.o.rcgu.o')):
        table = subprocess.check_output(['readelf', '-sW', obj], text=True)
        for line in table.splitlines():
            parts = line.split()
            if len(parts) == 8 and parts[3] in ('FUNC', 'OBJECT') and parts[4] == 'GLOBAL':
                if int(parts[2]) in SIZES and parts[6].isdigit():
                    definitions.setdefault(parts[-1], []).append(obj)
    name, = [name for name, objs in definitions.items()
             if '..exch..FeeRateMap$GT$11deserialize' in name and len(objs) == 1]
    refs = [name]
    result = []
    for i, name in enumerate(refs):
        obj, = definitions[name]
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            sym, = table.get_symbol_by_name(name)
            sec = elf.get_section(sym['st_shndx'])
            size = SIZES[i]
            lo = sym['st_value']
            check(sym['st_size'] == size and lo + size <= sec['sh_size']
                  and (i in (4, 7) or (not lo and size == sec['sh_size'])), 'compiler extent')
            check(sym['st_info']['type'] == ('STT_OBJECT' if i in (1, 4, 7) else 'STT_FUNC'),
                  'compiler symbol kind')
            rel = elf.get_section_by_name('.rela' + sec.name)
            fields = []
            if rel:
                for r in rel.iter_relocations():
                    offset = r['r_offset']
                    label = table.get_symbol(r['r_info_sym']).name
                    fields.append([offset, r['r_info_type'], r['r_addend']])
                    if i == 6:
                        literal = elf.get_section(table.get_symbol(r["r_info_sym"])["st_shndx"])
                        check(literal.name.startswith(".rodata."), "expectation section")
                        description = literal.data()
                    if i in (0, 1):
                        refs.append(label)
            result.append((sec.data()[lo:lo + size], fields))
    result.append((description, []))
    check(len(result) == 8, 'compiler references')
    for index, fragment in [(2, 'serde_core..de..Unexpected'), (3, 'core..fmt..Display'),
                            (5, 'rmp_serde..decode..Error'), (6, 'serde_core..de..Expected')]:
        check(fragment in refs[index], 'compiler dispatch')
    return result


def digest(b):
    return sha256(b).hexdigest()


def destination(target, start, i):
    return start + i + 4 + struct.unpack_from('<i', target, i)[0]


def compare(body, target, fields, start=START):
    check(len(body) == len(target) == 150, 'extent')
    check(fields == [[i, t, -4] for i, t, _ in FIELDS], 'relocations')
    cursor = 0
    for i, _, address in FIELDS:
        check(body[cursor:i] == target[cursor:i], 'code')
        check(body[i:i+4] == bytes(4), 'placed operand')
        check(destination(target, start, i) == address, 'referent')
        cursor = i + 4
    check(body[cursor:] == target[cursor:], 'tail')


def analyze(items):
    check([len(b) for b, _ in items] == SIZES, 'sizes')
    body, fields = items[0]
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        check(digest(f.read()) == SHA, 'target')
        elf = ELFFile(f)
        def section(name):
            s = elf.get_section_by_name(name)
            return s['sh_addr'], s.data()
        hdr, index = section('.eh_frame_hdr')
        frame, raw = section('.eh_frame')
        regions = [section(n) for n in ('.text', '.rodata', '.data.rel.ro')]
        dynamic = {a: dest for a, kind, dest in struct.iter_unpack(
            '<QQq', section('.rela.dyn')[1]) if kind == 8 and a in (0x64676b8, 0x64dfed0)}
    check(dynamic == {0x64676b8: 0x36cd3f0, 0x64dfed0: 0x5c4f380}, 'vtable or GOT')

    def read(a, n):
        for base, data in regions:
            if base <= a and a + n <= base + len(data):
                return data[a-base:a-base+n]
        raise ValueError('section')

    expected = {NATIVE[i]: SIZES[i] for i in (0, 2, 3, 5, 6)}
    seen = {}
    twins = []
    mask = {j for i, _, _ in FIELDS for j in range(i, i+4)}
    check(index[:4] == bytes([1, 27, 3, 59]), 'header')
    for off in range(12, 12 + 8 * struct.unpack_from('<I', index, 8)[0], 8):
        address, record = struct.unpack_from('<ii', index, off)
        address += hdr
        if address >= 0x5490000 and address not in expected:
            continue
        p = record + hdr - frame
        delta, length = struct.unpack_from('<iI', raw, p+8)
        if address in expected or length == 150:
            check(p >= 0 and p+8+frame+delta == address, 'FDE')
            if address in expected:
                seen[address] = length
            elif length == 150:
                other = read(address, length)
                if all(i in mask or other[i] == b for i, b in enumerate(body)):
                    twins.append(dict(start=address, references=[
                        destination(other, address, i) for i, _, _ in FIELDS]))
    check(seen == expected and [t['start'] for t in twins] ==
          [0x2766800, 0x2923ef0, 0x4227fe0], 'extent or twins')
    target = read(START, 150)
    compare(body, target, fields)
    check(items[1] == (struct.pack('<4Q', 0, 0, 1, 0), [[24, 1, 0]]), 'visitor')
    check(items[4] == (b'\x0einvalid type: \xc0\x0b, expected \xc0\0', []), 'format')
    check(items[6][1] == [[14, 2, -4]] and
          destination(read(NATIVE[6], 25), NATIVE[6], 14) == NATIVE[7], 'expectation address')
    check(items[7] == (b'tuple struct FeeRateMapSerde', []), 'expectation')
    dependencies = []
    for a, (b, rels) in zip(NATIVE[1:], items[1:]):
        native = read(a, len(b))
        cursor = 0
        for off, kind, addend in rels:
            width = 8 if kind == 1 else 4
            check(cursor <= off <= len(b)-width and kind in (1, 2, 4, 9), 'helper field')
            check(b[cursor:off] == native[cursor:off] and b[off:off+width] == bytes(width),
                  'helper mismatch')
            cursor = off + width
        check(b[cursor:] == native[cursor:], 'helper tail')
        dependencies.append(dict(start=a, size=len(b), body_sha256=digest(b),
                                 target_body_sha256=digest(native), fields=rels))
    return dict(task=HERE.name, target_sha256=SHA, start=START, end=START+150,
                body_sha256=digest(body), target_body_sha256=digest(target),
                raw_equal_bytes=sum(a == b for a,b in zip(body, target)),
                raw_differences=[i for i in range(150) if body[i] != target[i]],
                relocations=[dict(offset=i, width=4, type=t, addend=-4, target_va=hex(a))
                             for i,t,a in FIELDS], non_relocation_diffs=0,
                dependencies=dependencies, uncredited_twins=twins)


def saved():
    rec = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    deps = (HERE / 'dependencies.bin').read_bytes()
    check(len(deps) == sum(SIZES[1:]), 'dependency bytes')
    # The existing exchange window owns this address. Reuse its unmodified
    # compiler bytes only after equality with this new build was established.
    source = HERE.parent / 'RE-008-alt-exchange-book-records/bodies.bin'
    items = [(source.read_bytes()[130229:130379],
              [[r['offset'], r['type'], r['addend']] for r in rec['relocations']])]
    for dep in rec['dependencies']:
        n = dep['size']
        items.append((deps[:n], dep['fields']))
        deps = deps[n:]
    check(analyze(items) == rec, 'record')
    return items


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    args = parser.parse_args()
    items = saved()
    if args.build:
        (ROOT/'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            check(extract(runpy.run_path(str(BUILD))['build'](Path(tmp))) == items, 'rebuild')
    print(HERE.name, SHA)
    print('0x36a54a0..0x36a5536 131/150 raw, all 130 outside five fields, three twins excluded')
