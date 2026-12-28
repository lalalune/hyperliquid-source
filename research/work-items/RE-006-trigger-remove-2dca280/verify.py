"""MIT. RE-006 static comparison of the node #115 wide row removal specialization."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = str(HERE.relative_to(ROOT))
PREFIX = 'node115-re006-trigger-remove-'
spec = importlib.util.spec_from_file_location('option', HERE.parent / 'RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)
level, v, check, sha = option.level, option.v, option.check, option.sha

COPY, RESUME = 0x64df508, 0x63f0a50
LOW = ('16binary_search_by', '9remove_kv', 'memcpy', 'memcpy', '9wrap_copy', 'memcpy')
HIGH = ('11remove_tree', '16binary_search_by', 'memcpy', '9wrap_copy', 'memcpy')
TAIL = ('9from_iter', 'BTreeMap', 'memcpy', '8free_row', '_Unwind_Resume')
TARGETS = {
    0x2dca280: (0x24c68e0, 0x26e08d0, COPY, COPY, 0x24d9e10, COPY, 0x235f3a0, 0x2474750, COPY, 0x2e02220, RESUME),
    0x2dca860: (0x24c68e0, 0x26df7a0, COPY, COPY, 0x24d9e10, COPY, 0x2373c50, 0x2474750, COPY, 0x2e02220, RESUME),
    0x4dde1c0: (0x51d9190, 0x57fbf50, COPY, 0x580f770, COPY, 0x5b8bb50, 0x52490a0, COPY, 0x4dfc9c0, RESUME),
    0x4ddcae0: (0x51d7d80, 0x57fbf50, COPY, 0x580f770, COPY, 0x5b9f4a0, 0x52490a0, COPY, 0x4dfc9c0, RESUME),
}
# Parent, map pointer calculation, call, return tag test, result slot, Location.
CALLERS = {
    0x2dca280: (0x23ce3e0, 0xea1, 0xeb5, 0xf01, 0x660, 0x1fd9),
    0x2dca860: (0x23d0600, 0xeb1, 0xec5, 0xeca, 0x6e0, 0x1f96),
    0x4dde1c0: (0x58e1400, 0xd7, 0xe8, 0xed, 0x560, 0xa44),
    0x4ddcae0: (0x58e2a80, 0xd5, 0xe6, 0x137, 0x550, 0xacb),
}


def names(upper):
    return (HIGH if upper else LOW) + TAIL


def replace(text, orig, new):
    check(text.count(orig) == 1, orig)
    return text.replace(orig, new)


def build(upper, penalty=50):
    allocator, main, roots, mymap = [p.read_text(encoding="utf-8") for p in option.INPUTS]
    first = '    pub ring: VecDeque<RingEntry>,\n'
    second = '    pub priorities: L1Map<PriorityKey, usize>,\n'
    roots = replace(roots, first + second, second + first)
    main = (allocator.split('#[allow(dead_code)]')[0] + main.split('#[global_allocator]')[0]
            + '#[unsafe(no_mangle)] pub fn retain()' + main.split('fn main()')[1])
    mymap = replace(mymap, '#[inline]\n    fn demote_if_small', '#[inline(always)]\n    fn demote_if_small')
    invariant = '''
            // SAFETY: take replaces only the Large payload. Collection owns
            // the detached tree and has no access to this exclusive borrow.
            unsafe { std::hint::assert_unchecked(matches!(self, Self::Large(_))); }'''
    mymap = replace(mymap, '*self = Self::Small(std::mem::take(tree).into_iter().collect());',
                    'let rows = std::mem::take(tree).into_iter().collect();' + invariant +
                    '\n            *self = Self::Small(rows);')
    roots = replace(roots, 'pub fn lremove(m: &mut L1Map<i64, Level>, k: &i64) -> Option<Level>',
                    'pub fn lremove(m: &mut L1Map<u64, Trigger>, k: &u64) -> Option<Trigger>')
    roots += (HERE / 'row.rs').read_text(encoding="utf-8")
    if upper:
        mymap = replace(mymap, 'Self::Large(tree) => tree.remove(key),',
                        'Self::Large(tree) => remove_tree(tree, key),')
        mymap += '''
#[inline(never)]
fn remove_tree<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> {
    tree.remove(key)
}
'''
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source, encoding="utf-8")
        flags = option.FLAGS + ['-Ccodegen-units=4']
        rlib = flags + ['-Cllvm-args=-inline-call-penalty=25', '-Crelocation-model=pie']
        subprocess.run(rlib + ['--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + [f'-Cllvm-args=-inline-call-penalty={penalty}', '--crate-type=staticlib', '-Csave-temps', '-Clto=thin', '--extern',
                                'foundation_map_replay=libfoundation_map_replay.rlib', 'main.rs'],
                       check=True, cwd=out)
        sections = {}
        objects = []
        for path in sorted(out.glob('main.foundation_map_replay*.o')):
            with path.open('rb') as f:
                elf = v.ELFFile(f)
                for idx, sec in enumerate(elf.iter_sections()):
                    if not sec.name.startswith('.text.'):
                        continue
                    rel = elf.get_section_by_name('.rela' + sec.name)
                    fields = []
                    if rel:
                        syms = elf.get_section(rel['sh_link'])
                        for r in rel.iter_relocations():
                            sym = syms.get_symbol(r['r_info_sym'])
                            name = sym.name or elf.get_section(sym['st_shndx']).name
                            fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], name])
                    sections[sec.name] = dict(body=sec.data().hex(), fields=fields)
                    if penalty == 80:
                        if 'SpecFromIter' in sec.name and sec.data_size == 581 and '9from_iter' in sec.name:
                            objects.append(option.extract(elf, idx, sec))
                        continue
                    if 'L1Map$LT$K$C$V$GT$6remove17h' in sec.name and any('free_row' in r[3] for r in fields):
                        objects.append(option.extract(elf, idx, sec))
        obj, = objects
        if penalty == 80:
            return obj
        if penalty != 50:
            raw = bytes.fromhex(obj['body'])
            return dict(length=len(raw), sha256=sha(raw))
        obj['helpers'] = {}
        for r, name in zip(obj['fields'], names(upper), strict=True):
            if name not in ('memcpy', '_Unwind_Resume'):
                key = '.text.' + r['symbol'].removeprefix('.text.')
                obj['helpers'][name] = sections[key]
        return obj


def place(obj, va, targets):
    body = bytearray.fromhex(obj['body'])
    bindings = []
    for name, dest, r in zip(names(va >= 0x4000000), targets, obj['fields'], strict=True):
        k = r['offset']
        check(name in r['symbol'] and r['addend'] == -4 and body[k:k+4] == bytes(4), 'symbol')
        if name == 'memcpy':
            check(r['kind'] == 9 and body[k-2:k] == b'\xff\x15' and dest == COPY, 'GOT')
            start = k-2
        else:
            check(r['kind'] == 4 and body[k-1] == 0xe8, 'direct')
            start = k-1
        struct.pack_into('<i', body, k, dest + r['addend'] - (va + k))
        bindings.append([start, k, dest])
    return bytes(body), bindings


def helpers(obj, va, targets):
    for name, addr in zip(names(va >= 0x4000000), targets, strict=True):
        if name not in obj['helpers']:
            continue
        helper = obj['helpers'][name]
        n = v.fde(addr)[0]
        src = bytearray.fromhex(helper['body'])
        dst = v.data('.text', addr, n)
        if name not in ('9from_iter', '11remove_tree'):
            v.registered(addr, 'foundation')
        holes = set()
        for k, kind, add, symbol in helper['fields']:
            check(kind in (2, 4, 9) and 0 <= k <= len(src)-4 and src[k:k+4] == bytes(4), 'helper field')
            if name == '8free_row':
                check(kind == 9 and add == -4 and symbol == 'sdallocx', 'row dealloc')
                slot, = [a for a, d in v.slots.items() if d == 0x635de30]
                struct.pack_into('<i', src, k, slot + add - (addr + k))
            else:
                holes.update(range(k, k+4))
        diffs = None if n != len(src) else [i for i in range(n) if i not in holes and src[i] != dst[i]]
        print(name, hex(addr), len(src), n, sha(src), 'excluded fields (bytes)', len(holes), 'differences', diffs)
        if name in ('8free_row', '16binary_search_by', '9wrap_copy', '9remove_kv'):
            check(diffs == [], 'helper comparison')


def route(va, links):
    upper = va >= 0x4000000
    parent, map_site, call, tag, slot, site = CALLERS[va]
    ins = level.code(parent)
    v.expect(ins, map_site, 'lea rsi, [rax + 0x20]')
    v.expect(ins, call, f'call {va:#x}')
    v.expect(ins, tag, f'cmp dword ptr [rsp + {slot:#x}], 3')
    check({map_site, call, tag} <= v.reachable(parent, ins, [0]), 'caller')
    i = ins[site]
    check(i.mnemonic == 'lea' and i.operands[1].mem.base == v.cs.x86.X86_REG_RIP, 'Location')
    loc = i.address + i.size + i.operands[1].mem.disp
    path = b'l1/src/book/level.rs'
    check(loc == (0x64a3508 if upper else 0x642f9c8) and
          v.data('.rodata', level.relative[loc], len(path)) == path and
          v.data('.data.rel.ro', loc+8, 16) == struct.pack('<QII', len(path), 32, 54), 'book path')
    print(f'{parent:#x}+{call:#x} -> {va:#x}, tag +{tag:#x}, level.rs +{site:#x} via {loc:#x}')
    ins = level.code(va)
    check(v.calls(ins) == {i: dest for i, _, dest in links}, 'calls')
    pads = ([(0x1da, 0x1e9, 0x257, 0), (0x1fc, 0x201, 0x23f, 0)] if upper else
            [(0x2a8, 0x2ba, 0x325, 0), (0x2cd, 0x2d2, 0x30d, 0)])
    check(v.pads(v.fde(va)[1]) == pads, 'pads')
    unreachable = set(ins) - v.reachable(va, ins, [0, pads[0][2], pads[1][2]])
    check(unreachable == (set() if upper else {0x7a}), 'CFG')
    if not upper:
        v.expect(ins, 0x7a, 'nop word ptr [rax + rax]')
        v.expect(ins, 0x5a, 'seta r10b')
    for off, text in [
        (0x1c, f'jno {va+(0x38 if upper else 0x93):#x}'),
        (0x85 if upper else 0x126, 'imul rax, rbp, 0xe0'),
        (0x123 if upper else 0x1df, 'cmp rax, 3'),
        (0x15a if upper else 0x20d, 'movabs rax, 0x8000000000000000'),
        (0x16a if upper else 0x21d, 'cmp r12, 0x20'),
        (0x16e if upper else 0x221, 'setb cl'),
        (0x184 if upper else 0x237, 'mov qword ptr [r14 + 8], 0'),
        (0x18c if upper else 0x23f, 'mov qword ptr [r14 + 0x18], 0'),
        (0x262 if upper else 0x32d, 'cmp rax, 3'),
        (0x26a if upper else 0x335, 'cmp eax, 2'),
        (0x270 if upper else 0x33b, 'lea rdi, [rsp + rcx*8]'),
    ]:
        v.expect(ins, off, text)
    check(v.data('.text', va+pads[1][1], 19) == v.data('.text', va+pads[1][2]+3, 19), 'exceptional install')
    print(len(ins), 'instructions, both installs equal, pads', pads)


def collect(obj, blob, windows, records):
    raw = bytes.fromhex(obj['body'])
    print('collector unlinked', len(raw), sha(raw))
    for parent, va in ((0x2dca280, 0x235f3a0), (0x2dca860, 0x2373c50)):
        v.expect(level.code(parent), 0x2b5, f'call {va:#x}')
        body = bytearray(raw)
        links = []
        for r in obj['fields']:
            k, kind, name = r['offset'], r['kind'], r['symbol']
            check(raw[k:k+4] == bytes(4) and r['addend'] == -4, 'collector RELA')
            if kind == 9:
                if name == 'memcpy':
                    slot, dest = COPY, None
                    check(k == 0x111 and body[k-3:k] == b'\x48\x8b\x1d', 'memcpy load')
                else:
                    got = {'handle_error': 0x141e264, 'malloc': 0x6355830, 'panic_in_cleanup': 0x1680cab}
                    dest, = [a for suffix, a in got.items() if name.endswith(suffix)]
                    slot, = [s for s, value in v.slots.items() if value == dest]
                    check(body[k-2:k] == b'\xff\x15', 'indirect handler')
            else:
                check(kind == 4 and body[k-1] == 0xe8, 'collector direct')
                direct = {'10dying_next': 0x244b6e0, '4drop17h': 0x247eff0,
                          'do_reserve_and_handle': 0x231e050,
                          'drop_in_place$LT$alloc..vec..Vec': 0x2301170, '_Unwind_Resume': v.resume}
                dest, = [a for token, a in direct.items() if token in name]
                slot = dest
            if dest not in (None, v.resume):
                v.registered(dest, 'foundation')
            struct.pack_into('<i', body, k, slot + r['addend'] - (va + k))
            links.append([k, slot, dest])
        check(len(links) == 15 and sum(r['kind'] == 9 for r in obj['fields']) == 6, 'collector references')
        target = level.compare(va, bytes(body), [])
        level.unwind(va, obj)
        ins = level.code(va)
        # All landing pads from the complete matched exception table.
        pads = [0x1e5, 0x1f7, 0x1fd, 0x202, 0x226, 0x22c, 0x23f]
        check(set(ins) == v.reachable(va, ins, [0, *pads]), 'collector CFG')
        for off, text in [
            (0x14, 'mov rbx, qword ptr [rsi + 0x40]'), (0x18, 'imul rsi, rbx, 0xe0'),
            (0x1f, f'movabs rax, {((1<<63)-1)//224:#x}'), (0x2c, f'jbe {va+0x38:#x}'),
            (0x5b, 'mov eax, 8'), (0x143, 'imul rcx, rcx, 0xd8'),
            (0x157, 'mov edx, 0xd0'), (0x15f, 'call rbx'), (0x161, 'cmp r12, 3'),
            (0x16f, 'mov edx, 0xd0'), (0x17a, 'call rbx'), (0x17f, 'add r14, 0xe0'),
        ]:
            v.expect(ins, off, text)
        limit = ins[0x1f].operands[1].imm
        stride = ins[0x18].operands[2].imm
        for count in (0, 1, 31, 32, limit, limit+1):
            check((count <= limit) == (count*stride < 1 << 63), 'size boundary')
            print('rows', count, 'bytes', count*stride, 'fits', count <= limit)
        diffs = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
        print('unplaced differences', diffs)
        print('bindings', [[hex(k), hex(s), hex(d) if d else 'memcpy'] for k, s, d in links])
        print(f'{parent:#x}+0x2b5 -> {va:#x}..{va+len(body):#x}', len(body), sha(body), 'placed differences []')
        v.reject('extent', lambda: level.compare(va, body[:-1], []))
        for k in [x[0] for x in links] + [0x1b, 0x21, 0x2c, 0x5c, 0x146, 0x158, 0x164, 0x170, 0x182]:
            bad = bytearray(body)
            bad[k] ^= 1
            print(f'flip {k:#x}', end=' ')
            v.reject('text', lambda: level.compare(va, bad, []))
        v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00'+obj['lsda'][2:])))
        frame = bytearray.fromhex(obj['frame'])
        frame[21] ^= 1
        v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
        windows.append(dict(
            id=PREFIX+f'collect-{va:x}', component='orderbook', dependency='rust-alloc',
            target='node115', start=va, end=va+len(body),
            label=f'Collect 224-byte book rows on tree demotion ({va:#x})',
            target_body_sha256=sha(target), source_kind='sysroot-crate rebuild',
            boundary_basis='Complete #115 FDE, Rust 1.95.0 SpecFromIter, removal caller, CFI and LSDA',
            source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
            evidence=REL+'/windows.json', relocations=None))
        records.append(dict(start=va, bindings=links, unplaced_differences=diffs, fde=v.index[va]))
        blob.extend(body)


def replay(objects, controls):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('ThinLTO penalty 25 controls', controls)
    check([c['length'] for c in controls] == [1101, 859], 'control')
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
              and v.resume == RESUME, 'imports')
        # Represent the external import by its slot, with no runtime address assumed.
        v.slots[COPY] = COPY
        for va, targets in TARGETS.items():
            upper = va >= 0x4000000
            obj = objects[int(upper)]
            body, links = place(obj, va, targets)
            target = level.compare(va, body, [])
            level.unwind(va, obj)
            route(va, links)
            helpers(obj, va, targets)
            diffs = [k for k, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), target)) if a != b]
            print('unplaced differences', diffs)
            print('bindings', [[hex(k) for k in link] for link in links])
            print(f'{va:#x}..{va+len(body):#x}', len(body), sha(body), 'placed differences []')
            other, = [row for addr, row in TARGETS.items() if addr != va and len(row) == len(targets)]
            for i, dest in enumerate(other):
                if targets[i] == dest:
                    continue
                swapped = list(targets)
                swapped[i] = dest
                print('swap', hex(targets[i]), 'to', hex(dest), end=' ')
                v.reject('text', lambda: level.compare(va, place(obj, va, swapped)[0], []))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            tests = ([0x8b, 0x126, 0x16d, 0x16f, 0x207, 0x248, 0x265, 0x26c] if upper else
                     [0x5b, 0x12c, 0x1e2, 0x220, 0x222, 0x2d8, 0x316, 0x330, 0x337])
            for k in [x[1] for x in links] + tests:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00'+obj['lsda'][2:])))
            frame = bytearray.fromhex(obj['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            windows.append(dict(
                id=PREFIX+f'{va:x}', component='orderbook', target='node115', start=va, end=va+len(body),
                label=f'Book map removal, unsigned key and 216-byte value ({va:#x})',
                target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, book caller, both map variants, matching CFI and LSDA',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
                evidence=REL+'/windows.json', relocations=None))
            records.append(dict(start=va, bindings=links, unplaced_differences=diffs, fde=v.index[va]))
            blob.extend(body)
        collect(objects[2], blob, windows, records)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs={
        str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in [*option.INPUTS, HERE/'row.rs']},
        controls=controls, compiled=objects, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        objects = [build(False), build(True), build(False, 80)]
        check(objects == [build(False), build(True), build(False, 80)], 'repeat builds')
        controls = [build(high, 25) for high in (False, True)]
        print('repeat builds equal, rlib PIE penalty 25, ThinLTO penalty 50 and collector 80')
    else:
        saved = json.loads((HERE/'windows.json').read_bytes())
        objects, controls = saved['compiled'], saved['controls']
    for name, data in replay(objects, controls).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        option.REL, option.PREFIX = REL, PREFIX
        option.register()
