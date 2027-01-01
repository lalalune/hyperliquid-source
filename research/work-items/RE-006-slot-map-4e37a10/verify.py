"""RE-006. Compare three complete IndexMap functions in Linux x86-64 node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-slot-map-4e37a10'
PREFIX = 'node115-re006-slot-map-'
spec = importlib.util.spec_from_file_location(
    'option', 'research/work-items/RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)
level, v, sha, check = option.level, option.v, option.sha, option.check
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor/'
RES = Path('src/node115-risk-spot-hold-reserve/vendor')
REL_VENDOR = Path('src/node115-risk-spot-hold-release/vendor')
LIBS = {'equivalent': RES/'equivalent-1.0.3', 'hashbrown': RES/'hashbrown-0.15.2',
        'indexmap': REL_VENDOR/'indexmap-2.10.0'}
# VA, extent, field count, observed book edges and selected post-call uses.
ROWS = {
    'pop': (0x26f6010, 452, 12, [
        (0x23ce3e0, 0xf42, 'cmp dword ptr [rsp + 0x90], 1'),
        (0x23d0600, 0xf06, 'cmp dword ptr [rsp + 0xa0], 1')]),
    'remove': (0x4e37a10, 1100, 18, [
        (0x58e1400, 0x103, 'cmp rax, 1'), (0x58e2a80, 0x14d, 'cmp rax, 1')]),
    'position': (0x4ef4010, 319, 8, [
        (0x58e4300, 0x2d5, 'cmp rax, 1'), (0x5b6d8f0, 0x9e, 'cmp rax, 1')]),
}
PANIC = {
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'swap_remove13assert_failed': (0x64df6d0, 0x141e2da),
    'panic_bounds_check': (0x64df620, 0x1680cbf),
    'expect_failed': (0x64df770, 0x1680bd0),
}
# Target-derived Location groups keyed by the unlinked line and column.
RAW = {(88, 9): 0x64379d8, (89, 9): 0x64379f0, (1886, 29): 0x6437a08,
       (2444, 22): 0x6437a50, (3113, 13): 0x6437ab0, (3118, 9): 0x6437ac8}
UPPER = {(88, 9): 0x649eb08, (89, 9): 0x649eb20, (1886, 29): 0x649eb38,
         (2444, 22): 0x649ec40, (3113, 13): 0x649ed90, (3118, 9): 0x649eda8,
         (59, 35): 0x649e948, (75, 10): 0x649e960}


def extract(elf, name):
    idx = elf.get_section_index('.text.'+name)
    text = elf.get_section(idx)
    rela = elf.get_section_by_name('.rela'+text.name)
    syms = elf.get_section(rela['sh_link'])
    sym, = syms.get_symbol_by_name(name)
    check((sym['st_shndx'], sym['st_value'], sym['st_size']) == (idx, 0, text.data_size), 'symbol')
    fields = []
    for r in rela.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        kind = r['r_info_type']
        check(kind in (2, 9) and r['r_addend'] == -4 and not s['st_value'], 'RELA')
        field = dict(offset=r['r_offset'], kind=kind, addend=-4, symbol=s.name)
        if kind == 2:
            sec = elf.get_section(s['st_shndx'])
            field.update(symbol=sec.name, data=sec.data().hex())
            if sec.name.startswith('.data.rel.ro'):
                link, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                check((link['r_info_type'], link['r_offset']) == (1, 0), 'R_X86_64_64')
                path = syms.get_symbol(link['r_info_sym'])
                start = path['st_value'] + link['r_addend']
                n, = struct.unpack_from('<Q', sec.data(), 8)
                pool = elf.get_section(path['st_shndx']).data()
                field.update(path=pool[start:start+n].decode(), path_offset=start)
        fields.append(field)
    unwind = elf.get_section_by_name('.rela.eh_frame')
    ref, = [r for r in unwind.iter_relocations()
            if syms.get_symbol(r['r_info_sym'])['st_shndx'] == idx]
    check(ref['r_info_type'] == 2 and not ref['r_addend'], 'FDE reference')
    pos = ref['r_offset'] - 8
    raw = elf.get_section_by_name('.eh_frame').data()
    cie = pos + 4 - level.word(raw, pos+4)
    return dict(body=text.data().hex(), fields=fields, frame=level.record(raw, pos).hex(),
                cie=level.record(raw, cie).hex())


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)
        rust = ['rustc', '+1.95.0', '--edition=2021', '-Awarnings', '-O', '-Coverflow-checks=yes',
                '-Ccodegen-units=1', '--crate-type=rlib', '-L', tmp, '--out-dir', tmp]
        for name, path in LIBS.items():
            alias = 'indexmap' if name == 'indexmap' else path.name
            args = ['--crate-name', name, f'--remap-path-prefix={path}={VENDOR}{alias}']
            if name == 'indexmap':
                args += ['--cfg', 'feature="std"', '--extern', 'equivalent',
                         '--extern', f'hashbrown={out}/libhashbrown.rlib']
            subprocess.run(rust + args + [path/'src/lib.rs'], check=True)
        objects = {}
        (out/'slots.rs').write_bytes((HERE/'slots.rs').read_bytes())
        for mode in ('default', 'peel30'):
            args = [f'--remap-path-prefix={tmp}=slot-probe', '--extern', 'indexmap', '--emit=obj', '-Cllvm-args=-inline-threshold=650']
            if mode == 'peel30':
                args += ['-Cllvm-args=-switch-peel-threshold=30']
            subprocess.run(rust + args + [out/'slots.rs'], check=True)
            with (out/'slots.o').open('rb') as stream:
                elf = v.ELFFile(stream)
                objects[mode] = {key: extract(elf, key) for key in ROWS}
        return objects


def resolve(name, field, relative):
    if field['kind'] == 9:
        (slot, target), = [pair for suffix, pair in PANIC.items() if field['symbol'].endswith(suffix)]
        check(relative[slot] == target, 'panic pointer')
        return slot, target
    check(field['kind'] == 2, 'PC32')
    raw = bytes.fromhex(field['data'])
    if 'path' not in field:
        check(raw == b'index not found' == v.data('.rodata', 0x918ea0, len(raw)), 'literal')
        return 0x918ea0, None
    ptr, size, line, col = struct.unpack('<QQII', raw)
    loc = (RAW if name == 'pop' else UPPER)[line, col]
    path = field['path'].encode()
    check(not ptr and len(path) == size and v.data('.rodata', relative[loc], size) == path
          and v.data('.data.rel.ro', loc, 24) == raw, 'Location')
    return loc, relative[loc]


def place(name, obj, relative):
    va, _, count, _ = ROWS[name]
    result = bytearray.fromhex(obj['body'])
    bindings = []
    for field in obj['fields']:
        off = field['offset']
        slot, dest = resolve(name, field, relative)
        check(not level.word(result, off) and field['addend'] == -4, 'operand')
        struct.pack_into('<i', result, off, slot + field['addend'] - (va + off))
        bindings.append([off, slot, dest])
    check(len(bindings) == count, 'field count')
    return bytes(result), bindings


def unwind(va, obj):
    fde = v.index[va]
    frame = bytes.fromhex(obj['frame'])
    cie = bytes.fromhex(obj['cie'])
    target = v.data('.eh_frame', fde, level.word(v.data('.eh_frame', fde, 4), 0)+4)
    pointer = fde + 4 - level.word(target, 4)
    check(cie == v.data('.eh_frame', pointer, len(cie)) and len(cie) == 24, 'CIE')
    # The object's last record can contain another four DW_CFA_nop bytes.
    padding = 4 if va == 0x4e37a10 else 0
    check(level.word(frame, 0)+4 == len(frame) and frame[8:12] == bytes(4)
          and frame[12:] == target[12:] + bytes(padding), 'CFI')
    return dict(fde=fde, cie=pointer, target_frame=target.hex(), object_nop_bytes=padding)


def edges(va, callers):
    for parent, off, use in callers:
        ins = level.code(parent)
        v.expect(ins, off, f'call {va:#x}')
        v.expect(ins, off+5, use)
        check(off in v.reachable(parent, ins, [0]), 'call reachability')
        print(f'{parent:#x}+{off:#x} -> {va:#x}', use)
        if va == 0x4ef4010:
            v.registered(parent, 'orderbook')
            index = off + (0x14 if parent == 0x58e4300 else 0x10)
            v.expect(ins, index, 'cmp rdx, rsi')
            v.expect(ins, index+0x12, 'mov rcx, qword ptr [rax + rcx*8 + 0x10]')
    ins = level.code(va)
    missed = set(ins) - v.reachable(va, ins, [0])
    check(all(ins[k].mnemonic == 'nop' for k in missed), 'CFG padding')
    print('instructions', len(ins), 'unreachable NOP offsets', sorted(missed))


def replay(objects):
    v.image = Path(level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    v.windows = {w['start']: w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    records, windows, blob = [], [], bytearray()
    with Path(level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for slot, helper in PANIC.values():
            v.registered(helper, 'foundation')
            print(f'{slot:#x} -> {helper:#x}', v.windows[helper]['id'])
        for name, (va, size, _, callers) in ROWS.items():
            check(v.fde(va) == (size, None), 'FDE range and augmentation')
            target = v.data('.text', va, size)
            edges(va, callers)
            mode = 'peel30' if name == 'position' else 'default'
            obj = objects[mode][name]
            raw = bytes.fromhex(obj['body'])
            placed, bindings = place(name, obj, relative)
            level.compare(va, placed, [])
            meta = unwind(va, obj)
            diff = [i for i in range(size) if raw[i] != target[i]]
            print(name, mode, hex(va), size, sha(placed), 'unplaced differences', diff)
            print('bindings', bindings, 'placed differences []', 'FDE', hex(meta['fde']))
            other = objects['default' if mode == 'peel30' else 'peel30'][name]
            alt, _ = place(name, other, relative)
            delta = [k for k, (a, b) in enumerate(zip(target, alt)) if a != b] if len(alt) == size else None
            print('alternate build', len(alt), 'differences', delta)
            if name == 'position':
                check(len(delta) == 29, 'switch control')
                v.reject('CFI', lambda: unwind(va, other))
            elif name == 'remove':
                check(len(alt) == 1106, 'length control')
                v.reject('extent', lambda: level.compare(va, alt, []))
            else:
                check(alt == target, 'pop across modes')
            v.reject('extent', lambda: level.compare(va, placed[:-1], []))
            for i in range(size):
                mutation = bytearray(placed)
                mutation[i] ^= 1
                check(mutation != target, 'mutation')
                try:
                    level.compare(va, mutation, [])
                except ValueError as err:
                    check(str(err) == 'text', 'mutation reason')
                else:
                    raise ValueError('mutation accepted')
            print(size, 'single-byte text mutations rejected')
            first = obj['fields'][0]
            v.reject('Location', lambda: resolve(name, dict(first, path='X'+first['path'][1:]), relative))
            v.reject('panic pointer', lambda: place(name, obj, relative | {0x64df520: 0x1681e40}))
            bad = bytearray.fromhex(obj['frame'])
            bad[19] ^= 1
            v.reject('CFI', lambda: unwind(va, dict(obj, frame=bad.hex())))
            records.append(dict(name=name, mode=mode, va=va, raw_misses=diff, bindings=bindings,
                                unwind=meta, alternate_length=len(alt), alternate_misses=delta))
            windows.append(dict(
                id=PREFIX+f'{va:x}', component='orderbook', dependency='vendored-crates',
                target='node115', start=va, end=va+len(placed),
                label=f'IndexMap book slot {name} ({va:#x})', target_body_sha256=sha(target),
                source_kind='Rust IndexMap 2.10.0 and hashbrown 0.15.2 probe',
                boundary_basis='Complete #115 FDE, two book callers, matched CFI and panic Locations',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(placed)),
                evidence=REL+'/windows.json', relocations=None))
            blob.extend(placed)
    inputs = {str(f): sha(f.read_bytes()) for p in LIBS.values() for f in sorted((p/'src').rglob('*.rs'))}
    inputs['slots.rs'] = sha((HERE/'slots.rs').read_bytes())
    doc = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs=inputs, objects=objects,
               records=records, windows=windows)
    return {'windows.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        objects = build()
        check(objects == build(), 'repeat builds')
        print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(), 'repeat builds agree')
    else:
        objects = json.loads((HERE/'windows.json').read_bytes())['objects']
    for name, data in replay(objects).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        option.REL, option.PREFIX = REL, PREFIX
        option.register()
