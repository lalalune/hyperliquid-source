"""RE-006 #3915. Static comparison of the priority range constructor and callees."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = 'research/work-items/RE-006-priority-range-2dbd590'
PREFIX = 'node115-re006-priority-range-ctor-'
spec = importlib.util.spec_from_file_location(
    'level', HERE.parent / 'RE-006-level-conversion-2343820/verify.py')
level = importlib.util.module_from_spec(spec)
spec.loader.exec_module(level)
v, check, sha = level.v, level.check, level.sha
INPUTS = [level.RANGE / name for name in ('main.rs', 'roots.rs', 'mymap.rs')] + [HERE / 'range.rs']
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-Awarnings', '-O', '-Coverflow-checks=yes',
         '-Clto=thin', '-Ccodegen-units=6', '--emit=obj', 'main.rs']
# Linked bindings observed in #115. One row per distinct constructor.
# Root, tree, <=, <, slice Location, jump tables, panic literals/Locations, next, callers.
ROWS = [
    (0x2dbd590, 0x1d67720, 0x24c4910, 0x24c4aa0, 0x644f690, 0x5cd3f4,
     (0x5cd9f7, 0x641fc98, 0x5cd9c1, 0x641fc80), 0x262dc90,
     [(0x23ebea0, 0x2abf, 0x2acc), (0x23f0a80, 0x2f95, 0x2fa2)]),
    (0x4dce580, 0x4d3a440, 0x57f2e20, 0x57f30a0, 0x64bb250, 0x913084,
     (0x913687, 0x649a690, 0x913651, 0x649a678), 0x4e188f0,
     [(0x5911890, 0xde, 0xe8), (0x5911b30, 0xde, 0xe8)]),
]


def fields(elf, section):
    rel = elf.get_section_by_name('.rela' + section.name)
    if not rel:
        return []
    syms = elf.get_section(rel['sh_link'])
    result = []
    for r in rel.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        check(not s['st_value'], 'symbol offset')
        result.append(dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                           symbol=s.name or elf.get_section(s['st_shndx']).name))
    return result


def frame(elf, idx):
    refs = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(refs['sh_link'])
    frames = elf.get_section(refs['sh_info']).data()
    off, = [r['r_offset'] for r in refs.iter_relocations()
            if syms.get_symbol(r['r_info_sym'])['st_shndx'] == idx and
            r['r_info_type'] == 2 and r['r_addend'] == 0]
    cie = off - 4 - level.word(frames, off - 4)
    return dict(cie=level.record(frames, cie).hex(), frame=level.record(frames, off-8).hex(), lsda='')


def extract(files):
    objects = {}
    for file in files:
        elf = v.ELFFile(file)
        for idx, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith('.text.'):
                continue
            if '5range17' in sec.name and 'mymap' in sec.name:
                role = 'root'
            elif 'find_leaf_edges_spanning_range' in sec.name:
                role = 'tree'
            elif 'partition_point' in sec.name and sec.data_size == 390:
                role = 'partition' + str(sum(k.startswith('partition') for k in objects))
            else:
                continue
            check(role not in objects, 'duplicate function')
            aliases = sorted(s.name for s in elf.get_section_by_name('.symtab').iter_symbols()
                             if s['st_shndx'] == idx and s.name and not s['st_value'])
            objects[role] = dict(name=sec.name, aliases=aliases, body=sec.data().hex(),
                                 fields=fields(elf, sec), **frame(elf, idx))
    check(len(objects) == 4, 'function count')
    data = {}
    for obj in objects.values():
        for r in obj['fields']:
            if r['kind'] != 2 or r['symbol'] in data:
                continue
            name = r['symbol']
            hits = []
            for file in files:
                elf = v.ELFFile(file)
                sec = elf.get_section_by_name(name)
                if sec is None:
                    for sym in elf.get_section_by_name('.symtab').iter_symbols():
                        if sym.name == name and isinstance(sym['st_shndx'], int):
                            check(sym['st_value'] == 0, 'data symbol offset')
                            sec = elf.get_section(sym['st_shndx'])
                if sec is None:
                    continue
                entry = dict(raw=sec.data().hex(), fields=fields(elf, sec))
                if sec.name.startswith('.data.rel.ro'):
                    ref, = entry['fields']
                    check((ref['offset'], ref['kind']) == (0, 1), 'path relocation')
                    path = elf.get_section_by_name(ref['symbol'])
                    if path is None:
                        path, = [other.get_section(sym['st_shndx']) for other in map(v.ELFFile, files)
                                 for sym in other.get_section_by_name('.symtab').iter_symbols()
                                 if sym.name == ref['symbol'] and isinstance(sym['st_shndx'], int)
                                 and sym['st_value'] == 0]
                    entry['path'] = path.data()[ref['addend']:][:level.word(sec.data(), 8)].decode()
                hits.append(entry)
            data[name], = hits
    objects['data'] = data
    return objects


def build(derived=False):
    main, roots, source, method = [p.read_text(encoding="utf-8") for p in INPUTS]
    main = ('#[path = "roots.rs"] mod r;\nuse std::hint::black_box as b;\n\n\nfn main()'
            + main.split('fn main()')[1])
    if not derived:
        roots = roots.replace('PartialEq, Eq', 'Eq') + """
impl PartialEq for PriorityKey {
    fn eq(&self, rhs: &Self) -> bool {
        self.priority == rhs.priority && self.oid == rhs.oid
    }
}
"""
    start = source.rindex('impl<K: Ord, V> L1Map', 0, source.index('    pub fn range<R'))
    end = source.index("\nimpl<'a, K, V> Iterator for Range", start)
    source = source[:start] + method + source[end:]
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        out = Path(tmp)
        for name, text in zip(('main.rs', 'roots.rs', 'mymap.rs'), (main, roots, source)):
            (out / name).write_text(text, encoding="utf-8")
        subprocess.run(FLAGS, cwd=out, check=True)
        files = [p.open('rb') for p in sorted(out.glob('main.main*.o'))]
        try:
            return extract(files)
        finally:
            for file in files:
                file.close()


def place(va, obj, targets):
    body = bytearray.fromhex(obj['body'])
    check(len(targets) == len(obj['fields']), 'field count')
    for r, target in zip(obj['fields'], targets):
        k = r['offset']
        check(body[k:k+4] == bytes(4), 'empty field')
        struct.pack_into('<i', body, k, target + r['addend'] - (va + k))
    return bytes(body)


def check_data(objects, row):
    root, tree, _, _, loc, base, diagnostics, *_ = row
    fields = objects['tree']['fields']
    table = objects['data'][fields[0]['symbol']]
    check(len(table['fields']) == 16 and len(bytes.fromhex(table['raw'])) == 64, 'table extent')
    code = level.code(tree)
    for j, r in enumerate(table['fields']):
        check(r['kind'] == 2 and r['symbol'] == objects['tree']['name'] and
              r['offset'] == j*4 and r['addend'] - (j%4)*4 in code, 'switch target')
    raw = place(base, dict(body=table['raw'], fields=table['fields']), [tree]*16)
    check(v.data('.rodata', base, 64) == raw, 'jump tables')
    print(f'jump tables {base:#x}', raw.hex())
    for field, addr in zip([objects['root']['fields'][5], fields[1], fields[2],
                            fields[4], fields[5]], (loc, *diagnostics)):
        data = objects['data'][field['symbol']]
        raw = bytes.fromhex(data['raw'])
        if 'path' in data:
            name = data['path'].encode()
            check(len(raw) == 24 and raw[:8] == bytes(8) and
                  level.word(raw, 8) == len(name) and
                  v.data('.rodata', level.relative[addr], len(name)) == name and
                  v.data('.data.rel.ro', addr, 24) == raw, 'location')
            print(f'Location {addr:#x}', data['path'], *struct.unpack_from('<II', raw, 16))
        else:
            check(not data['fields'] and v.data('.rodata', addr, len(raw)) == raw, 'panic literal')
            print(f'literal {addr:#x}', raw)


def check_route(row):
    va, tree, le, lt, _, _, _, nxt, callers = row
    v.registered(nxt, 'orderbook')
    for caller, site, after in callers:
        code = level.code(caller)
        v.expect(code, site, f'call {va:#x}')
        v.expect(code, after, f'call {nxt:#x}')
        print(f'{caller:#x}+{site:#x} -> {va:#x}, +{after:#x} -> {nxt:#x}')
    ins = level.code(va)
    check(len(ins) == 166 and set(ins) == v.reachable(va, ins, [0]), 'constructor CFG')
    check(v.calls(ins) == {0xed: tree, 0x112: le, 0x14c: lt, 0x16a: lt, 0x180: le,
                           0x224: 0x16817e0}, 'constructor calls')
    for off, op in [(0x54, 'setae r9b'), (0x5e, 'setae sil'), (0x8a, f'je {va+0xb2:#x}'),
                    (0x98, 'seta r8b'), (0xa1, 'seta dil'), (0xb8, 'neg rcx'),
                    (0xf2, 'mov qword ptr [rbx], 2'), (0x172, f'jae {va+0x18a:#x}'),
                    (0x174, 'mov qword ptr [rbx], 0'), (0x191, f'ja {va+0x218:#x}'),
                    (0x1ef, 'mov qword ptr [rbx], 1')]:
        v.expect(ins, off, op)


def compare(va, obj, targets, flips=()):
    body = place(va, obj, targets)
    captured = level.compare(va, body, [])
    level.unwind(va, obj)
    diff = [k for k, (a,b) in enumerate(zip(bytes.fromhex(obj['body']), captured)) if a != b]
    print(f'{va:#x} size {len(body)} unlinked differences', diff, 'placed differences []', sha(body))
    print('bindings', [hex(x) for x in targets])
    if flips:
        v.reject('extent', lambda: level.compare(va, body[:-1], []))
        for k in list(flips) + [r['offset'] for r in obj['fields']]:
            bad = bytearray(body)
            bad[k] ^= 1
            print(f'flip {k:#x}', end=' ')
            v.reject('text', lambda: level.compare(va, bad, []))
        bad = bytearray.fromhex(obj['frame'])
        bad[-1] ^= 1
        v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=bad.hex())))
    return body, dict(start=va, length=len(body), unlinked_differences=diff,
                      bindings=targets, placed_differences=[], sha256=sha(body))


def verify(objects, control):
    root = objects['root']
    tree = objects['tree']
    calls = root['fields']
    check([r['kind'] for r in calls] == [4]*5 + [2, 9] and
          all(r['addend'] == -4 for r in calls) and
          calls[0]['symbol'] in tree['aliases'] and 'slice_index_fail' in calls[6]['symbol'],
          'root relocation roles')
    for r, role in zip(calls[1:5], ('partition0', 'partition1', 'partition1', 'partition0')):
        check(r['symbol'] in objects[role]['aliases'], 'partition alias')
    fields = tree['fields']
    check([r['kind'] for r in fields] == [2,2,2,9,2,2,9] + [2]*11 and
          all('panic_fmt' in fields[k]['symbol'] for k in (3,6)) and
          all(r['symbol'] == fields[0]['symbol'] for r in fields[7:]), 'tree relocation roles')
    for slot, addr in [(0x64df570, 0x16817e0), (0x64df6b8, 0x1680e80)]:
        check([s for s,t in v.slots.items() if t == addr] == [slot], 'GOT slot')
        v.registered(addr, 'foundation')
        print(f'GOT {slot:#x} -> {addr:#x}')
    windows, records, blob = [], [], bytearray()
    for row in ROWS:
        va, search, le, lt, loc, table, diag, *_ = row
        check_route(row)
        check_data(objects, row)
        for addr, role in ((le,'partition0'), (lt,'partition1')):
            v.registered(addr, 'orderbook')
            _, rec = compare(addr, objects[role], [])
            records.append(rec)
        v.reject('text', lambda: level.compare(le, bytes.fromhex(objects['partition1']['body']), []))
        v.registered(search, 'foundation')
        refs = [table, *diag[:2], 0x64df6b8, *diag[2:], 0x64df6b8] + [table]*11
        _, rec = compare(search, tree, refs)
        records.append(rec)
        raw = bytes.fromhex(control['body'])
        holes = {r['offset'] + j for r in control['fields'] for j in range(4)}
        target = v.data('.text', search, v.fde(search)[0])
        miss = [k for k,(a,b) in enumerate(zip(raw,target)) if k not in holes and a != b]
        check(len(raw) == len(target) == 1760 and len(holes) == 72 and len(miss) == 205,
              'derived equality control')
        print('derived PartialEq tree', sha(raw), len(miss), 'differences outside fields')
        rec['derived_eq_misses'] = miss
        body, rec = compare(va, root, [search, le, lt, lt, le, loc, 0x64df570],
                            (0x55, 0x8a, 0x99, 0x172, 0x192, 0x1f2))
        records.append(rec)
        windows.append(dict(id=PREFIX + f'{va:x}', component='orderbook', target='node115',
                            start=va, end=va+len(body), label=f'Priority range constructor at {va:#x}',
                            target_body_sha256=sha(body), source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete #115 FDE, caller pairs and CFI checked',
                            source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob),
                                        body_sha256=sha(body)), evidence=REL+'/windows.json',
                            relocations=None))
        blob.extend(body)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), flags=FLAGS,
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS},
                  objects=objects, control=control, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2) + '\n').encode(), 'bodies.bin': blob}


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'rebuild', 'register'):
        parser.add_argument('--'+flag, action='store_true')
    args = parser.parse_args()
    v.image = (ROOT / level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'node digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(), *FLAGS)
    if args.write or args.rebuild:
        objects = build()
        check(objects == build(), 'double build')
        control = build(derived=True)['tree']
    else:
        saved = json.loads((HERE/'windows.json').read_text(encoding="utf-8"))
        objects, control = saved['objects'], saved['control']
    v.windows = {w['start']: w for w in json.loads(
        (ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT / level.TARGET).open('rb') as file:
        v.elf = v.ELFFile(file)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a:t for a,i,t in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for name, data in verify(objects, control).items():
            if args.write:
                (HERE/name).write_bytes(data)
            check((HERE/name).read_bytes() == data, name)
    if args.register:
        level.REL, level.PREFIX = REL, PREFIX
        level.register()


if __name__ == '__main__':
    main()
