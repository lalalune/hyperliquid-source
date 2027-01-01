"""RE-005 #3912. Check the settlement set ordering used by OutcomeDeployOperation."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent / 'RE-005-i3912-spot-deploy-rmp'))
import check as frame
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

R = frame.R
NEXT = 0x5133fb0
CALLS = {0x4d3cf40: 0x4d3d550, 0x4ed3fb0: 0x4ed4732, 0x4fb6730: 0x4fb6eb2,
         0x542f600: 0x542fd82, 0x582a4f0: 0x582ac72}
TARGETS = {
    'ordering': (0x51c8e40, 0x51c95ba, CALLS, 'memcmp', 14, 1930),
    'equality': (0x5241290, 0x524181b, {0x4e0a200: 0x4e0a3d8, 0x4ef64c0: 0x4ef6698,
                                      0x5432280: 0x54324b7}, 'bcmp', 12, 1420),
    'insert': (0x51d1c60, 0x51d1f8a, {0x48207c0: 0x482087a, 0x48d6480: 0x48d6891,
                                    0x56937a0: 0x56938d8}),
}
WINDOW_PREFIX = 'node115-aw-settlement-iterator-'


def functions(folder):
    return {name: (path, code, fields) for path in sorted(folder.glob('settlement.*.o'))
            for name, code, fields in R.read_object(path)[0]}


def callee(funcs, caller):
    (_, _, fields), = [fn for name, fn in funcs.items() if caller in name]
    name, = [name for f, (kind, name) in fields if f['kind'] == 4 and kind == 'symbol'
             and ('Iterator6cmp_by17h' in name or 'PartialEq$GT$2eq17h' in name)]
    return name


def operands(obj, name):
    """Keep raw PC32 symbol identities, including rustc's anonymous Location records."""
    syms = obj.get_section_by_name('.symtab')
    func, = syms.get_symbol_by_name(name)
    sec = obj.get_section(func['st_shndx'])
    require(func['st_info']['type'] == 'STT_FUNC' and func['st_value'] == 0 and
            func['st_size'] == sec['sh_size'], 'whole function section')
    rel = obj.get_section_by_name('.rela' + sec.name)
    return [(dict(offset=r['r_offset'], kind=r['r_info_type'], width=4, addend=r['r_addend']),
             syms.get_symbol(r['r_info_sym'])) for r in rel.iter_relocations()]


def location(obj, symbol, image, dest, relative, suffix=b'/btree/navigate.rs'):
    """Compare the two Location structures and the paths behind their relocated pointers."""
    sec = obj.get_section(symbol['st_shndx'])
    require(symbol['st_value'] == 0 and len(sec.data()) == 24, 'Location')
    r, = obj.get_section_by_name('.rela' + sec.name).iter_relocations()
    require((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0), 'path relocation')
    path = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    n, line, column = struct.unpack('<QII', sec.data()[8:])
    data = obj.get_section(path['st_shndx']).data()[path['st_value']:][:n]
    require(sec.data() == image.at(dest, 24) and len(data) == n and
            data == image.at(relative[dest], n) and data.endswith(suffix), 'panic data')
    return [data.decode(), line, column]


def bindings(image, obj, iterator, funcs, libc):
    # Collect bindings from the separately matched Iter::next and dynamic imports.
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name('.dynsym')
        relative, imports = {}, []
        for rel in elf.get_section_by_name('.rela.dyn').iter_relocations():
            if rel['r_info_type'] == 8:
                relative[rel['r_offset']] = rel['r_addend']
            elif rel['r_info_type'] == 6 and dyn.get_symbol(rel['r_info_sym']).name == libc:
                imports.append(rel['r_offset'])
    slot, = imports
    name, = [n for n in funcs if 'btree..map..Iter' in n and '4next17h' in n]
    path, body, fields = funcs[name]
    require(path == iterator and len(body) == 536 and
            compare(body, image.body(NEXT), [f for f, _ in fields])['relocation_qualified'], 'Iter::next')
    slots = {libc: slot}
    locations = {}
    for field, sym in operands(obj, name):
        addr = image.operand(NEXT, field['offset'])
        require(field['addend'] == -4 and slots.setdefault(sym.name, addr) == addr, 'witness slot')
        if field['kind'] == 2:
            locations[addr] = location(obj, sym, image, addr, relative)
        else:
            require(field['kind'] == 9 and sym.name.endswith('13unwrap_failed'), 'panic symbol')
            helper = relative[addr]
            require(helper == 0x1680c10 and image.body(helper)[4:10] == bytes.fromhex('4889fa488d3d')
                    and image.at(image.operand(helper, 10), 43) ==
                    b'called `Option::unwrap()` on a `None` value', 'unwrap helper')
    require(len(slots) == 4 and len(locations) == 2, 'witness referents')
    return slots, locations


def check(image, directory, mode, source_offset):
    start, end, calls, libc, count, negative = TARGETS[mode]
    funcs = functions(directory / mode)
    if mode == 'ordering':
        name = callee(funcs, 'compare_sets')
        control = funcs[callee(funcs, 'compare_iters')][1]
    else:
        name = callee(funcs, 'set_eq')
        control, = [b for n, (_, b, _) in funcs.items() if 'settlement5equal17h' in n]
    path, code, fields = funcs[name]
    require(len(control) == negative and len(code) == end - start and image.ends[start] == end, 'extent')
    target = image.body(start)
    for parent, site in calls.items():
        require(parent <= site and site+5 <= image.ends[parent] and image.at(site, 1) == b'\xe8'
                and image.operand(site, 1) == start, 'caller')
    with path.open('rb') as fh:
        obj = ELFFile(fh)
        slots, locations = bindings(image, obj, path, funcs, libc)
        rels = [(f, sym.name) for f, sym in operands(obj, name)]
    masks = [f for f, _ in fields]
    require([f for f, _ in rels] == masks and len(masks) == count, 'object fields')
    raw = compare(code, target, masks)
    require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == end-start-count*4, 'fixed bytes')
    destinations = []
    for f, symbol in rels:
        off = f['offset']
        dest = slots[symbol]
        require(f['kind'] == (2 if dest in locations else 9) and f['addend'] == -4
                and code[off:off+4] == bytes(4), 'field type')
        destinations.append(dest)

    def valid(candidate, captured):
        return (len(candidate) == len(captured) == end-start and
                compare(candidate, captured, masks)['relocation_qualified'] and
                all(struct.unpack_from('<i', captured, f['offset'])[0] + start + f['offset'] + 4 == dest
                    for f, dest in zip(masks, destinations, strict=True)))

    require(valid(code, target), 'destination mismatch')
    for bad in (control, code[:-1], code+b'\0'):
        require(not valid(bad, target), 'accepted wrong extent')
    for offset in [0, len(code)-1] + [f['offset'] for f in masks]:
        mutated = bytearray(target)
        mutated[offset] ^= 1
        require(not valid(code, mutated), 'accepted changed target')
    print(hex(start), name, 'set', len(code), 'direct', len(control), 'raw', raw['raw_equal_bytes'],
          'fixed', raw['equal_non_relocation_bytes'], 'referents', list(map(hex, destinations)))
    print('Rejected direct iterator, truncation, extension, both endpoint flips and', count, 'operand flips')
    return code, path, dict(start=start, end=end, symbol=name, source_offset=source_offset, source_body_sha256=digest(code),
                            target_sha256=digest(target), comparison=raw, relocations=masks,
                            destinations=destinations, locations=locations, callers=calls,
                            direct_iterator_bytes=len(control), direct_iterator_sha256=digest(control))


def insertion(image, directory, control_dir, source_offset):
    start, end, calls = TARGETS['insert'][:3]
    funcs = {n: (p, b, f) for p in sorted(directory.glob('*.o'))
             for n, b, f in R.read_object(p)[0]}
    name, = [n for n in funcs if 'BTreeMap' in n and '6insert17h' in n]
    path, code, fields = funcs[name]
    control, = [b for p in control_dir.glob('insert.insert*.o')
                for n, b, _ in R.read_object(p)[0] if n == name]
    require(len(code) == 810 and image.ends[start] == end and len(control) == 818, 'insert extent')
    for parent, site in calls.items():
        require(parent <= site and site+5 <= image.ends[parent] and image.at(site, 1) == b'\xe8'
                and image.operand(site, 1) == start, 'insert caller')
    masks = [f for f, _ in fields]
    target = image.body(start)
    raw = compare(code, target, masks)
    require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == 750, 'insert bytes')
    relative, external = {}, {}
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name('.dynsym')
        for section in ('.rela.dyn', '.rela.plt'):
            for r in elf.get_section_by_name(section).iter_relocations():
                if r['r_info_type'] == 8:
                    relative[r['r_offset']] = r['r_addend']
                elif r['r_info_type'] in (6, 7):
                    external[r['r_offset']] = dyn.get_symbol(r['r_info_sym']).name
    expected = [0x4d3cb30, 0x51c5500, 0x64df508, 0x4c37410, 0x64df480, 0x64df508,
                0x64df508, 0x64df490, 0x4585c0, 0x649a4b0, 0x64df730, 0x4c33cd0,
                0x64df4c0, 0x51c5500, 0x63f0a50]
    helpers = {}
    data_file, = directory.glob('insert.insert.*-cgu.0.rcgu.o')
    with path.open('rb') as fh, data_file.open('rb') as df:
        data_obj = ELFFile(df)
        obj = ELFFile(fh)
        for (f, sym), mask, dest in zip(operands(obj, name), masks, expected, strict=True):
            off, kind = f['offset'], f['kind']
            require(f == mask and f['addend'] == -4 and code[off:off+4] == bytes(4), 'insert field')
            symbol = sym.name
            if kind == 2:
                sym, = data_obj.get_section_by_name('.symtab').get_symbol_by_name(symbol)
            if dest == 0x4585c0:
                msg = data_obj.get_section(sym['st_shndx']).data()[sym['st_value']:][:32]
                require(kind == 2 and msg == image.at(dest, 32) == b'assertion failed: idx < CAPACITY', 'literal')
            elif dest == 0x649a4b0:
                require(kind == 2, 'location field')
                loc = location(data_obj, sym, image, dest, relative, b'/btree/node.rs')
            elif symbol == '_Unwind_Resume':
                require(kind == 4 and image.at(dest, 2) == b'\xff\x25'
                        and external[image.operand(dest, 2)] == symbol, 'PLT')
            elif symbol == 'memcpy':
                require(kind == 9 and external[dest] == symbol, 'memcpy import')
            elif symbol == '_rjem_malloc':
                require(kind == 9 and relative[dest] == 0x6355830, 'allocator slot')
            else:
                require(kind in (4, 9), 'helper')
                addr = relative[dest] if kind == 9 else dest
                _, helper, rels = funcs[symbol]
                result = compare(helper, image.body(addr), [field for field, _ in rels])
                require(result['relocation_qualified'], symbol)
                helpers[hex(addr)] = dict(symbol=symbol, bytes=len(helper), raw=result['raw_equal_bytes'],
                                          fixed=result['equal_non_relocation_bytes'])
    require(len(helpers) == 7, 'helper count')

    def valid(captured):
        return (len(captured) == len(code) and compare(code, captured, masks)['relocation_qualified'] and
                all(struct.unpack_from('<i', captured, f['offset'])[0] + start + f['offset'] + 4 == dest
                    for f, dest in zip(masks, expected, strict=True)))

    require(valid(target) and not valid(control) and not valid(target[:-1])
            and not valid(target+b'\0'), 'insert comparison or boundary')
    for pos in [0, 1] + [f['offset'] for f in masks]:
        bad = bytearray(target)
        bad[pos] ^= 1
        require(not valid(bad), 'insert corruption')
    print(hex(start), name, len(code), 'default import limit', len(control), 'raw', raw['raw_equal_bytes'],
          'fixed', raw['equal_non_relocation_bytes'], 'referents', list(map(hex, expected)))
    print('Rejected default build, truncation, extension, two opcode flips and 15 operand flips')
    return code, path, dict(start=start, end=end, symbol=name, source_offset=source_offset,
                            source_body_sha256=digest(code), target_sha256=digest(target),
                            comparison=raw, relocations=masks, destinations=expected, helpers=helpers,
                            location=loc, callers=calls, default_bytes=len(control), default_sha256=digest(control))


def build_delta(records, bodies_sha, census_sha):
    proof = REL + '/census.json'
    source = REL + '/bodies.bin'
    windows = []
    for i, (mode, row) in enumerate(zip(TARGETS, records, strict=True)):
        start, end = TARGETS[mode][:2]
        require(row['start'] == start and row['end'] == end, 'record')
        dependency, label = (('rust-core', 'Iterator::cmp_by') if mode == 'ordering'
                             else ('rust-alloc', 'BTreeMap::eq' if mode == 'equality' else 'BTreeMap::insert'))
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency=dependency,
            target='node115', start=start, end=end, target_body_sha256=row['target_sha256'],
            label=f'{label} for BTreeSet<OutcomeSettlement> {mode} (layout model)',
            boundary_basis='Complete #115 FDE, STT_FUNC, equal CFI rows and LSDA',
            source_kind='Rust 1.95.0 sysroot monomorphization',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register():
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for start, end, *_ in TARGETS.values():
                require(w['end'] <= start or w['start'] >= end, w['id'])
    shards = {dep: ROOT/f'research/byte-windows/dep-{dep}-02.json' for dep in ('rust-core', 'rust-alloc')}
    docs = {dep: json.loads(file.read_bytes()) for dep, file in shards.items()}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for file in ('census.py', 'census.json', 'bodies.bin'):
            (folder/file).symlink_to(HERE/file)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        old = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = old
        result = json.loads(path.read_bytes())
    for dep, file in shards.items():
        doc = docs[dep]
        entries = [w for w in result['windows'] if w['dependency'] == dep]
        doc['windows'] = [w for w in doc['windows'] if w['id'] not in {e['id'] for e in entries}] + entries
        file.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--insert', type=Path, nargs=3, required=True)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'need two builds')
    image = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    body = b''
    rows = []
    for mode in TARGETS:
        if mode == 'insert':
            require(len({p.resolve() for p in args.insert}) == 3, 'need distinct insert builds')
            code, first, row = insertion(image, args.insert[0], args.insert[2], len(body))
            other, second, repeat = insertion(image, args.insert[1], args.insert[2], len(body))
        else:
            code, first, row = check(image, args.builds[0], mode, len(body))
            other, second, repeat = check(image, args.builds[1], mode, len(body))
        require(code == other and row == repeat and first.read_bytes() == second.read_bytes(), 'repeatability')
        frame.unwind(image, first, row['symbol'], row['start'])
        rows.append(dict(row, object_sha256=digest(first.read_bytes())))
        body += code
    doc = dict(target_sha256=R.SHA, records=rows)
    for file, data in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register()
