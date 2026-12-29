"""RE-010 #3919. Resolve Exchange field matcher relocations without using target instructions."""
import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-exchange-field-visitors'
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(BASE)]
import byte_windows_io
import match
import unwind_compare_115 as unwind

C = match.census
require = unwind.require
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
READERS = {
    0x2ba84b0: 0x1850600, 0x2baaea0: 0x1850600, 0x2baba10: 0x1d7f620,
    0x3bd7d50: 0x2fd7260, 0x3bdb2b0: 0x2fd7260, 0x3bda740: 0x3efb050,
    0x5474e00: 0x4827e70, 0x54777f0: 0x4827e70,
}


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def one(values):
    values = list(values)
    require(len(values) == 1, f'{len(values)} candidates')
    return values[0]


def compiled(directory):
    result = {}
    for path in match.objects(directory, 'exchange_fields'):
        obj = C.Obj(path)
        frame = unwind.Object(path.read_bytes())
        for fn in obj.funcs:
            name, body, fields, section, begin = fn
            if 'FieldVisitor' not in name or len(body) not in (2919, 10724):
                continue
            symbol = one(C.demangle([name]))
            require(symbol not in result, 'ambiguous symbol')
            cf = frame.frame(section, begin)
            require(cf and cf['range'] == len(body) and cf['lsda'] is None, 'source FDE')
            result[symbol] = obj, fn, cf
    require(len(result) == 3, 'expected three distinct visitor symbols')
    return result


def imports(elf):
    syms = elf.get_section_by_name('.dynsym')
    return [r['r_offset'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_info_type'] == 6 and r['r_addend'] == 0
            and syms.get_symbol(r['r_info_sym']).name == 'bcmp']


def arms(obj, fn, j, starts):
    """Recover all table boundaries from distinct LEAs. Each PC32 entry is relative to its table."""
    _, body, _, section, begin = fn
    code = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(body, 0))
    require(sum(x[1] for x in code) == len(body), 'incomplete decode')
    boundaries = {x[0] for x in code}
    size = len(obj.bytes(j))
    require(starts[0] == 0 and set(obj.relocs[j]) == set(range(0, size, 4)), 'table coverage')
    tables = {}
    for lo, hi in zip(starts, starts[1:] + [size]):
        labels = []
        for pos in range(lo, hi, 4):
            kind, sym, add = obj.relocs[j][pos]
            require(kind == 2 and sym['st_shndx'] == section, 'table relocation')
            label = sym['st_value'] + add - (pos - lo) - begin
            require(label in boundaries, 'non-instruction destination')
            labels.append(label)
        tables[lo] = labels
    return tables


def predict(ro, va, slots, functions):
    # Only target .rodata and dynamic import metadata enter this calculation.
    @lru_cache(None)
    def occurrences(data, alignment):
        pos, hits = -1, []
        while (pos := ro.find(data, pos + 1)) >= 0:
            if (va + pos) % alignment == 0:
                hits.append(va + pos)
        return hits

    starts = defaultdict(list)
    keys, pools, tables = {}, set(), {}
    for a, (obj, fn, _) in functions.items():
        table_offsets = defaultdict(list)
        for x, kind, sym, add in fn[2]:
            if kind == 9:
                require(sym.name == 'bcmp' and add == -4, 'unexpected GOT symbol')
                keys[a, x] = ('GLOB_DAT', sym.name)
                continue
            require(kind == 2, 'unexpected relocation kind')
            j, offset, size = obj.referent(sym, add + 4)
            section = obj.sections[j]
            require(section.name.startswith('.rodata'), 'data section')
            if obj.relocs.get(j):
                table_offsets[j].append(offset)
                keys[a, x] = ('table', offset)
            elif section['sh_flags'] & 16:
                require(section['sh_entsize'] == 16 and offset % 16 == 0, 'merge width')
                data = obj.bytes(j)[offset:offset + 16]
                pools.add(data)
                keys[a, x] = ('merge16', data)
            else:
                require(size > 32 and offset + size <= len(obj.bytes(j)), 'name size')
                keys[a, x] = ('name', obj.bytes(j)[offset:offset + size])
        j = one(table_offsets)
        tables[a] = arms(obj, fn, j, sorted(table_offsets[j]))
        for off, labels in tables[a].items():
            starts[a + labels[0]].append((a, off, labels))

    # At a possible table base B the first signed entry plus B must equal the first arm VA.
    candidates = defaultdict(list)
    require(va % 4 == 0, 'unaligned rodata')
    for idx, (word,) in enumerate(struct.iter_unpack('<i', ro[:len(ro)//4*4])):
        at = va + idx * 4
        for a, off, labels in starts.get(at + word, ()):
            expected = b''.join(struct.pack('<i', a + label - at) for label in labels)
            if ro[idx*4:idx*4 + len(expected)] == expected:
                candidates[a, off].append(at)
    bases = {key: one(values) for key, values in candidates.items()}
    anchors = [hits[0] for key in pools if len(hits := occurrences(key, 16)) == 1]
    lo, hi = min(anchors), max(anchors)
    plan = defaultdict(list)
    for a, (_, fn, _) in functions.items():
        for x, kind, sym, add in fn[2]:
            rule, key = keys[a, x]
            if rule == 'table':
                dest = bases[a, key]
                witness = dict(arms=tables[a][key])
            elif rule == 'merge16':
                hits = occurrences(key, 16)
                dest = one(v for v in hits if lo <= v <= hi)
                witness = dict(data=key.hex(), candidates=hits)
            elif rule == 'name':
                hits = occurrences(key, 1)
                distance = min(abs(v - bases[a, 0]) for v in hits)
                dest = one(v for v in hits if abs(v - bases[a, 0]) == distance)
                witness = dict(name=key.decode(), candidates=hits)
            else:
                dest = one(slots)
                witness = dict(import_name=key)
            plan[a].append(dict(offset=x, type=kind, addend=add, rule=rule, va=dest, **witness))
    return dict(singleton_anchors=len(anchors), pool_span=[lo, hi]), plan


def compare(image, builds, windows, metadata, plan):
    records, output = [], bytearray()
    for w in windows:
        a, end = w['start'], w['end']
        obj, fn, frame = builds[a]
        name, body, rel, _, _ = fn
        target = image.body(a, end - a)
        require(len(body) == end - a and digest(body) == w['body_sha256'], 'source body')
        require(digest(target) == w['target_body_sha256'], 'target body')
        require([dict(offset=x, type=k, addend=ad) for x, k, _, ad in rel] == w['relocations'],
                'archived relocation mismatch')
        old = C.byte_progress.compare(body, target, w['relocations'])
        require(old['relocation_qualified'] and old['raw_equal_bytes'] == w['raw_equal_bytes'], 'baseline')
        code = bytearray(body)
        for field in plan[a]:
            x = field['offset']
            delta = field['va'] - (a + x + 4)
            require(code[x:x+4] == bytes(4), 'nonempty or overlapping operand')
            struct.pack_into('<i', code, x, delta)
            require(struct.pack('<i', delta + 1) != target[x:x+4], 'shifted destination accepted')
        require(code == target, f'{a:#x} differences {[i for i,(x,y) in enumerate(zip(code,target)) if x!=y][:12]}')
        for i in range(len(code)):
            code[i] ^= 1
            require(code != target, 'accepted bit flip')
            code[i] ^= 1
        require(code[:-1] != target and code + b'\0' != target, 'extent control')
        want = image.frame(a)
        status = unwind.cause(frame, want)
        require(status in ('equal', 'padding'), 'different unwind program')
        reader = READERS[a]
        calls = [pc for pc, _, op, arg in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(
            image.body(reader, image.frame(reader)['range']), reader) if op == 'call' and arg == hex(a)]
        require(calls, 'reader xref')
        records.append(dict(start=a, end=end, symbol=name, reader=reader, calls=calls,
                            source_offset=len(output), unlinked_sha256=digest(body), placed_sha256=digest(code),
                            raw_before=old['raw_equal_bytes'], placed=plan[a], unwind=status,
                            cie=frame['cie'].hex(), fde_va=want['fde'], cie_va=want['cie_va'],
                            compiled_cfa=frame['cfa'].hex(), target_cfa=want['cfa'].hex(),
                            target_fde=image._record_bytes(want['fde']).hex()))
        print(hex(a), len(body), 'raw before', old['raw_equal_bytes'], 'after', len(code),
              'placed', len(rel), 'unwind', status, 'calls', [hex(c) for c in calls])
        output += code
    return dict(target_sha256=SHA, records=records, **metadata), bytes(output)


def run(directory):
    prior = json.loads((BASE / 'census.json').read_text(encoding="utf-8"))
    windows = prior['windows']
    require(prior['target_sha256'] == SHA and set(READERS) == {w['start'] for w in windows}, 'scope')
    symbols = compiled(directory)
    builds = {w['start']: symbols[w['symbol']] for w in windows}
    image = unwind.load_target()
    require(digest(image.data) == SHA, 'artifact')
    with (ROOT / unwind.TARGET).open('rb') as stream:
        elf = ELFFile(stream)
        ro = elf.get_section_by_name('.rodata')
        metadata, plan = predict(ro.data(), ro['sh_addr'], imports(elf), builds)
    print(SHA, metadata)
    return compare(image, builds, windows, metadata, plan)


def register(doc):
    shard = ROOT / 'research/byte-windows/fp-exchange.json'
    live = {w['start']: w for w in json.loads(shard.read_text(encoding="utf-8"))['windows']}
    index = json.loads((ROOT / byte_windows_io.REGISTRY).read_text(encoding="utf-8"))
    evidence = index['evidence_sha256']
    packet = HERE.relative_to(ROOT).as_posix()
    for file in ('comparison.json', 'placed.bin'):
        evidence[f'{packet}/{file}'] = digest((HERE / file).read_bytes())
    updates = {}
    for r in doc['records']:
        w = live[r['start']]
        if w['evidence'] == f'{packet}/comparison.json':
            w = w['prior_candidate']
        require(w['evidence'] == str(BASE.relative_to(ROOT) / 'census.json') and w['component'] == 'exchange'
                and w['end'] == r['end'] and w['source']['body_sha256'] == r['unlinked_sha256']
                and w['target_body_sha256'] == r['placed_sha256'], 'other comparison')
        source = dict(path=f'{packet}/placed.bin', encoding='binary', offset=r['source_offset'],
                      length=r['end']-r['start'], body_sha256=r['placed_sha256'])
        updates[w['id']] = dict(w, evidence=f'{packet}/comparison.json', prior_candidate=w,
                                source=source, relocations=None)
    byte_windows_io.replace_windows(ROOT, updates, evidence)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directories', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.directories[0].resolve() != args.directories[1].resolve(), 'use independent builds')
    doc, output = run(args.directories[0])
    require((doc, output) == run(args.directories[1]), 'two builds differ')
    for file, data in [('comparison.json', (json.dumps(doc, separators=(',', ':'))+'\n').encode()),
                       ('placed.bin', output)]:
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
    print('two builds agree, shifted operands rejected, byte controls', len(output))
    if args.register:
        register(doc)
