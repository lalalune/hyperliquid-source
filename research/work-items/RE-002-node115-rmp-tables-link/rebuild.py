"""Rebuild rmp-serde jump tables from ELF relocations and independently bind text references."""
import argparse
import capstone
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INPUTS = {'any-inner': 'anyinner', 'any-num': 'anynum', 'std-visitors': 'stdv', 'json-monomorph': 'json'}
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def digest(data):
    return sha256(data).hexdigest()


def require(result, tag):
    if not result:
        raise ValueError(tag)


def packet(stem):
    return HERE.with_name('RE-002-node115-rmp-serde-' + stem + '-census')


def source_tables(deps, stem, needed):
    tag = INPUTS[stem]
    found = {}
    for path in sorted(deps.glob('*' + tag + '*.rcgu.o')):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF') or b'.rela.rodata._ZN9rmp_serde6decode' not in raw:
            continue
        obj = ELFFile(BytesIO(raw))
        table = obj.get_section_by_name('.symtab')
        for name in sorted(needed):
            if name.encode() not in raw:
                continue
            text = obj.get_section_by_name('.text.'+name)
            ro = obj.get_section_by_name('.rodata.'+name)
            if not text or not ro:
                continue
            rs = obj.get_section_by_name('.rela.rodata.'+name)
            body = text.data()
            key = digest(body)
            require(ro.data() == bytes(ro.data_size) and ro['sh_addralign'] == 4, 'unlinked table')
            addends = []
            for r in rs.iter_relocations():
                s = table.get_symbol(r['r_info_sym'])
                require(r['r_info_type'] == 2 and r['r_offset'] == 4*len(addends)
                        and obj.get_section(s['st_shndx']).name == text.name and s['st_value'] == 0, 'PC32 arm')
                addends.append(r['r_addend'])
            require(4*len(addends) == ro.data_size, 'source table extent')
            refs = []
            shapes = []
            for r in obj.get_section_by_name('.rela.text.'+name).iter_relocations():
                s = table.get_symbol(r['r_info_sym'])
                off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
                shapes.append((off, kind, add))
                if isinstance(s['st_shndx'], int) and obj.get_section(s['st_shndx']).name == ro.name:
                    require(kind == 2 and not s['st_value'] and body[off:off+4] == bytes(4), 'table reference')
                    refs.append((off, add))
            entry = (key, sorted(shapes), addends, sorted(refs))
            require(found.setdefault(name, entry) == entry, 'ambiguous source')
    return found


def inspect(deps):
    prior = runpy.run_path(str(packet('any-inner')/'census.py'))
    image = (ROOT/prior['TARGET']).read_bytes()
    require(digest(image) == TARGET, 'node #115')
    text, ro, _, _, _, ends = prior['load_node115_elf'](image)
    base = text['offset'] - text['address']
    raw = image[ro['offset']:ro['offset']+ro['size']]
    first = ro['address']
    sources = {}
    templates_checked = 0
    keys = defaultdict(list)
    for stem in INPUTS:
        doc = json.loads((packet(stem)/'census.json').read_bytes())
        require(doc['target_sha256'] == TARGET, stem)
        records = [w for w in doc['windows'] if '9any_inner17h' in w['source_symbol']
                   or '7any_num17h' in w['source_symbol']]
        needed = {w['source_symbol'] for w in records}
        templates = source_tables(deps, stem, needed)
        require(set(templates) == needed, 'missing object symbols for ' + stem)
        templates_checked += len(needed)
        bodies = (packet(stem)/'bodies.bin').read_bytes()
        for w in records:
            name = w['source_symbol']
            key, shapes, addends, refs = templates[name]
            start, stop = w['start'], w['end']
            require(ends[start] == stop and key == w['source_body_sha256'], (stem, name))
            require(shapes == sorted((r['offset'],r['type'],r['addend']) for r in w['relocations']), 'census relocations')
            require(start not in sources and refs and refs[0][1] == -4, ('refs', name, refs))
            begin = w['source_body_offset']
            body = bodies[begin:begin + stop - start]
            require(digest(body) == key, 'source collection')
            sources[start] = (w, stem, addends, refs, body)
            keys[start+addends[0]].append(start)

    possible = defaultdict(list)
    for i, (disp,) in enumerate(struct.iter_unpack('<i', raw[:len(raw)//4*4])):
        va = first + i*4
        for start in keys.get(va+disp, ()):
            w, stem, addends, refs, _ = sources[start]
            buf = struct.pack('<'+'i'*len(addends), *(start+v-va-4*j for j,v in enumerate(addends)))
            if buf == raw[i*4:i*4+len(buf)]:
                possible[start].append(va)
    require(len(sources) == 2055 and templates_checked == 100, 'cohort')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembled = {}
    archive = bytearray()
    fields = bytearray()
    rows = ['id\tstart\ttable\tcells\tsubtables\ttable_offset\ttable_sha256\tfields_offset\tfield_pairs\tremaining_relocations\tunplaced_equal_bytes']
    stats = Counter()
    pieces = []
    by_layout = Counter()
    for start in sorted(sources):
        w, stem, addends, refs, body = sources[start]
        va, = possible[start]
        end = va + 4*len(addends)
        pieces.append((va, end))
        # Each application of a switch table uses the base computed by LEA.
        bases = sorted(add + 4 for off, add in refs)
        require(bases[0] == 0 and len(set(bases)) == len(bases)
                and all(0 <= b < end-va and b % 4 == 0 for b in bases), 'table boundaries')
        sizes = [(b-a)//4 for a,b in zip(bases, bases[1:]+[end-va], strict=True)]
        by_layout['+'.join(map(str,sizes))] += 1
        if body not in disassembled:
            instructions = list(decoder.disasm_lite(body, 0))
            require(instructions[-1][0]+instructions[-1][1] == len(body), 'complete object decoding')
            disassembled[body] = {pos for pos, _, _, _ in instructions}
        boundaries = disassembled[body]
        codelet = bytearray()
        for i, add in enumerate(addends):
            off = 4*i
            disp = start + add - (va+off)
            group = max(b for b in bases if b <= off)
            require(va+group+disp-start in boundaries, (w['id'], off, 'arm boundary'))
            codelet.extend(struct.pack('<i', disp))
        require(codelet == raw[va-first:end-first], 'jump cells')
        require(codelet != raw[va-first+4:end-first+4], 'shifted table')
        before = len(fields)
        for off, add in refs:
            position = start + off
            val = struct.pack('<i', va+add-position)
            require(image[base+position:base+position+4] == val, 'text operand')
            require(val != struct.pack('<i', va+4+add-position), 'wrong PC32 destination')
            stats['changed_field_bytes'] += sum(u != v for u,v in zip(body[off:off+4], val, strict=True))
            fields.extend(val)
        row = [w['id'], hex(start), hex(va), len(addends), '+'.join(map(str,sizes)),
               len(archive), digest(codelet), before, ','.join(f'{o}:{a}' for o,a in refs),
               len(w['relocations'])-len(refs), w['raw_equal_bytes']]
        rows.append('\t'.join(map(str, row)))
        archive.extend(codelet)
        stats.update(functions=1, tables=len(bases), cells=len(addends), fields=len(refs),
                     remaining_fields=len(w['relocations'])-len(refs))
    pieces.sort()
    require(all(a[1] <= b[0] for a,b in zip(pieces, pieces[1:])), 'overlapping ranges')
    doc = dict(target_sha256=TARGET, source_templates=templates_checked, counts=dict(stats),
               layouts=dict(sorted(by_layout.items())), table_bytes=len(archive), table_sha256=digest(archive),
               operand_bytes=len(fields), operand_sha256=digest(fields))
    print(json.dumps(doc))
    return {'linked-tables.bin': bytes(archive), 'text-operands.bin': bytes(fields),
            'placements.tsv': ('\n'.join(rows)+'\n').encode(), 'summary.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deps', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    for name, blob in inspect(args.deps).items():
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, 'replay '+name)
        print(digest(blob), name)
