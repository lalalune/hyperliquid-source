"""MIT. Static #115 comparison of BTreeMap removal on the wide book path."""
import argparse
from contextlib import ExitStack
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-tree-row-51d9190'
PREFIX = 'node115-re006-tree-row-'
PRIOR = ROOT/'research/work-items/RE-006-trigger-remove-2dca280'
spec = importlib.util.spec_from_file_location('trigger', PRIOR/'verify.py')
trigger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trigger)
option, level, v = trigger.option, trigger.level, trigger.v
check, sha, replace = trigger.check, trigger.sha, trigger.replace
INPUTS = [*option.INPUTS, PRIOR/'row.rs']
COPY = trigger.COPY
TRACK, DROP, FREE = 0x4d2fb90, 0x51c7af0, 0x635de30
PAIRS = [(0x4dde1c0, 0x51d9190), (0x4ddcae0, 0x51d7d80)]


def build(threshold):
    allocator, main, roots, mymap, row = [p.read_text() for p in INPUTS]
    first = '    pub ring: VecDeque<RingEntry>,\n'
    second = '    pub priorities: L1Map<PriorityKey, usize>,\n'
    roots = replace(roots, first + second, second + first)
    main = (allocator.split('#[allow(dead_code)]')[0] + main.split('#[global_allocator]')[0]
            + '#[unsafe(no_mangle)] pub fn retain()' + main.split('fn main()')[1])
    roots = replace(roots, 'pub fn lremove(m: &mut L1Map<i64, Level>, k: &i64) -> Option<Level>',
                    'pub fn lremove(m: &mut L1Map<u64, Trigger>, k: &u64) -> Option<Trigger>')
    roots += row + """
pub fn take_if(m: &mut std::collections::BTreeMap<u64, Trigger>,
               f: fn(&u64, &mut Trigger) -> bool) -> Option<(u64, Trigger)> {
    m.extract_if(.., f).next()
}
"""
    main = replace(main, 'pub fn retain() {', 'pub fn retain() { b(r::take_if as fn(_,_) -> _);')
    mymap = replace(mymap, 'Self::Large(tree) => tree.remove(key),',
                    'Self::Large(tree) => remove_tree(tree, key),')
    mymap += """
#[inline(never)]
fn remove_tree<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> {
    tree.remove(key)
}
"""
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp, ExitStack() as stack:
        out = Path(tmp)
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source)
        flags = option.FLAGS + ['-Ccodegen-units=4']
        subprocess.run(flags + ['-Cllvm-args=-inline-threshold=225', '-Crelocation-model=pie',
                                '--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + [f'-Cllvm-args=-inline-threshold={threshold}', '--crate-type=staticlib',
                                '-Csave-temps', '-Clto=thin', '--extern',
                                'foundation_map_replay=libfoundation_map_replay.rlib', 'main.rs'],
                       check=True, cwd=out)
        files = [v.ELFFile(stack.enter_context(p.open('rb'))) for p in sorted(out.glob('main.foundation*.o'))]
        defs = {}
        candidates = []
        for elf in files:
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name and isinstance(sym['st_shndx'], int):
                    defs.setdefault(sym.name, []).append((elf, sym))
            for idx, sec in enumerate(elf.iter_sections()):
                if sec.name.startswith('.text.') and 'BTreeMap' in sec.name and '6remove17' in sec.name:
                    fields = relocs(elf, sec)
                    if any('free_row' in r['symbol'] for r in fields):
                        candidates.append((elf, idx, sec, fields))
        elf, idx, sec, fields = candidates[0]
        check(len(candidates) == 1, 'unique removal')
        if threshold != 400:
            return dict(length=sec.data_size, sha256=sha(sec.data()))
        for field in fields:
            if field['kind'] == 2:
                (owner, sym), = defs[field['symbol']]
                data = owner.get_section(sym['st_shndx'])
                check(not sym['st_value'], 'data start')
                field['data'] = data.data().hex()
                if data.name.startswith('.data.rel.ro'):
                    rel = owner.get_section_by_name('.rela'+data.name)
                    r, = rel.iter_relocations()
                    path = owner.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                    check((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0), 'path pointer')
                    n = level.word(data.data(), 8)
                    field['path'] = owner.get_section(path['st_shndx']).data()[path['st_value']:][:n].decode()
            elif field['kind'] == 4 and field['symbol'] != '_Unwind_Resume':
                (owner, sym), = defs[field['symbol']]
                code = owner.get_section(sym['st_shndx'])
                check(not sym['st_value'] and sym['st_size'] == code.data_size, 'helper bounds')
                field['helper'] = dict(body=code.data().hex(), fields=relocs(owner, code))
        refs = elf.get_section_by_name('.rela.eh_frame')
        syms = elf.get_section(refs['sh_link'])
        frames = elf.get_section(refs['sh_info']).data()
        locs = {syms.get_symbol(r['r_info_sym'])['st_shndx']: r['r_offset'] for r in refs.iter_relocations()
                if r['r_info_type'] == 2 and not r['r_addend']}
        off = locs[idx]
        cie = off - 4 - level.word(frames, off - 4)
        exc = elf.get_section_index('.gcc_except_table.' + sec.name[6:])
        check(locs[exc] == off + 9, 'LSDA relocation')
        return dict(symbol=sec.name, body=sec.data().hex(), fields=fields,
                    cie=level.record(frames, cie).hex(), frame=level.record(frames, off - 8).hex(),
                    lsda=elf.get_section(exc).data().hex())


def relocs(elf, sec):
    table = elf.get_section_by_name('.rela' + sec.name)
    symbols = elf.get_section(table['sh_link'])
    return [dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                 symbol=symbols.get_symbol(r['r_info_sym']).name or
                 elf.get_section(symbols.get_symbol(r['r_info_sym'])['st_shndx']).name) for r in table.iter_relocations()]


def place(va, obj):
    raw = bytearray.fromhex(obj['body'])
    links = []
    for field in obj['fields']:
        k, kind, name = field['offset'], field['kind'], field['symbol']
        check(field['addend'] == -4 and raw[k:k+4] == bytes(4), 'RELA')
        if kind == 2:
            slot = {0x17b: 0x64a36d0, 0x18a: 0x913418, 0x191: 0x649a528}[k]
            data = bytes.fromhex(field['data'])
            if k == 0x18a:
                check(data == b'assertion failed: self.height > 0' and
                      v.data('.rodata', slot, len(data)) == data, 'assertion')
                dest = slot
            else:
                path = field['path'].encode()
                dest = level.relative[slot]
                check(len(data) == 24 and level.word(data, 8) == len(path) and
                      v.data('.data.rel.ro', slot, 24) == data and
                      v.data('.rodata', dest, len(path)) == path, 'Location')
        elif kind == 9:
            dest, = [d for token, d in [('memcpy', COPY), ('sdallocx', FREE),
                                       ('13unwrap_failed', 0x1680c10), ('9panicking5panic', 0x1680e60)]
                     if name.endswith(token)]
            slot, = [s for s, d in v.slots.items() if d == dest]
            check(raw[k-2:k] in (b'\xff\x15', b'\xff\x25', b'\x8b\x2d'), 'GOT')
        else:
            check(kind == 4 and raw[k-1] == 0xe8, 'direct')
            dest, = [d for token, d in [('18remove_kv_tracking', TRACK), ('8free_row', DROP),
                                       ('14remove_leaf_kv', 0x4d1cf30), ('_Unwind_Resume', v.resume)]
                     if token in name]
            slot = dest
        struct.pack_into('<i', raw, k, slot + field['addend'] - (va + k))
        links.append([k, slot, dest])
    return bytes(raw), links


def compare(va, obj):
    body, links = place(va, obj)
    target = level.compare(va, body, [])
    diffs = [i for i, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), target)) if a != b]
    print('unplaced differences', diffs)
    print('bindings', [[hex(k) for k in link] for link in links])
    print(f'{va:#x}..{va+len(body):#x}', len(body), sha(body), 'placed differences []')
    return body, dict(start=va, bindings=links, unplaced_differences=diffs, fde=v.index[va])


def replay(obj, control):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('ThinLTO threshold 50 control', control)
    check(control['length'] == 378, 'control')
    blob, windows, records = bytearray(), [], []
    v.windows = {w['start']: w for w in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT/level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        rel = v.section('.rela.dyn')
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', rel.data()) if i == 8}
        info, = [i for a, i, d in struct.iter_unpack('<QQq', rel.data()) if a == COPY and not d]
        check(info & 0xffffffff == 6 and v.section('.dynsym').get_symbol(info >> 32).name == 'memcpy'
              and v.resume == trigger.RESUME, 'imports')
        v.slots[COPY] = COPY
        for addr in [TRACK, DROP, 0x4d1cf30, FREE, 0x1680c10, 0x1680e60]:
            v.registered(addr, 'foundation')
        for dest, field in zip((TRACK, DROP), (r for r in obj['fields'] if 'helper' in r), strict=True):
            compare(dest, field['helper'])
        for index, key, reason in [(5, 'path', 'Location'), (7, 'data', 'assertion'), (8, 'data', 'Location')]:
            fields = obj['fields'].copy()
            value = fields[index][key]
            fields[index] = dict(fields[index], **{key: ('x' if key == 'path' else 'f') + value[1:]})
            v.reject(reason, lambda: place(PAIRS[0][1], dict(obj, fields=fields)))
        for parent, va in PAIRS:
            caller = level.code(parent)
            v.expect(caller, 0x2a, f'call {va:#x}')
            check(0x2a in v.reachable(parent, caller, [0]), 'caller')
            print(f'{parent:#x}+0x2a -> {va:#x}')
            body, record = compare(va, obj)
            check(len(body) == 453 and len(record['bindings']) == 12, 'extent and references')
            level.unwind(va, obj)
            ins = level.code(va)
            check(v.pads(v.fde(va)[1]) == [(0x178, 0x1a0, 0x1a2, 0)], 'landing pad')
            check(set(ins) - v.reachable(va, ins, [0, 0x1a2]) == {0x79}, 'CFG')
            for k, text in [
                (0x14, 'mov r12d, 3'), (0x1d, f'je {va+0x163:#x}'),
                (0x5a, 'seta r9b'), (0x79, 'nop dword ptr [rax]'), (0x87, f'jb {va+0x163:#x}'),
                (0xdd, 'dec qword ptr [r14 + 0x10]'), (0xe6, f'jne {va+0x126:#x}'),
                (0xee, f'je {va+0x178:#x}'), (0xfb, f'je {va+0x187:#x}'),
                (0x119, 'mov esi, 0xa10'), (0x143, 'cmp r14, 3'), (0x155, 'mov edx, 0xd0'),
                (0x1a5, 'cmp dword ptr [rsp + 0x38], 2'), (0x1b4, 'cmovne rdi, rax')
            ]:
                v.expect(ins, k, text)
            check(v.calls(ins) == {0xc5: TRACK, 0xd7: COPY, 0x120: FREE, 0x13d: COPY, 0x15a: COPY,
                                   0x17f: 0x1680c10, 0x19a: 0x1680e60, 0x1b8: DROP, 0x1c0: v.resume}, 'edges')
            other, = [a for _, a in PAIRS if a != va]
            print('reuse at', hex(other), end=' ')
            v.reject('text', lambda: level.compare(other, body, []))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [r[0] for r in record['bindings']] + [0x16, 0x5b, 0x88, 0xe7, 0x11a, 0x146, 0x1a9]:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00'+obj['lsda'][2:])))
            frame = bytearray.fromhex(obj['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            windows.append(dict(
                id=PREFIX+f'{va:x}', component='orderbook', dependency='rust-alloc',
                target='node115', start=va, end=va+len(body),
                label=f'BTreeMap removal of wide book row ({va:#x})',
                target_body_sha256=sha(body), source_kind='sysroot-crate rebuild',
                boundary_basis='Complete #115 FDE, Rust 1.95.0 BTreeMap::remove, book caller, CFI and LSDA',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
                evidence=REL+'/windows.json', relocations=None))
            records.append(record)
            blob.extend(body)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs={
        str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS},
        control=control, compiled=obj, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        obj = build(400)
        check(obj == build(400), 'repeat build')
        control = build(50)
        print('repeat builds equal, rlib threshold 225, ThinLTO threshold 400')
    else:
        saved = json.loads((HERE/'windows.json').read_bytes())
        obj, control = saved['compiled'], saved['control']
    for name, data in replay(obj, control).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        option.REL, option.PREFIX = REL, PREFIX
        option.register()
