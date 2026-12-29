"""MIT. RE-006 static comparison of the node #115 level removal specialization."""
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
PREFIX = 'node115-re006-level-remove-tree-'
spec = importlib.util.spec_from_file_location('option', HERE.parent / 'RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)
level, v, check, sha = option.level, option.v, option.check, option.sha
SYMBOLS = [
    '11remove_tree', '16binary_search_by', '9wrap_copy', '9from_iter',
    'drop_in_place$LT$alloc..collections..btree..map..IntoIter',
    'drop_in_place$LT$foundation_map_replay..Level', '_Unwind_Resume', '16panic_in_cleanup',
]
# Direct destinations from #115. Each row has its own tree, collector and Level cleanup.
TARGETS = {
    0x4dde9a0: (0x51d8cd0, 0x57f3ce0, 0x5811830, 0x5ba5d90, 0x5252e30, 0x4dfe080, 0x63f0a50, 0x1680cab),
    0x4dded40: (0x51d6200, 0x57f3ce0, 0x5811830, 0x5b88b10, 0x5252e30, 0x4de7ea0, 0x63f0a50, 0x1680cab),
}
CALLERS = {
    0x4dde9a0: ((0x58e2a80, 0x58e36c0), 0x73c, 0x1e0, 0xacb),
    0x4dded40: ((0x58e1400, 0x58e1f40), 0x6d6, 0xd0, 0xa44),
}


def replace(text, orig, new):
    check(text.count(orig) == 1, orig)
    return text.replace(orig, new)


def build(pie=True):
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
        rlib = flags + ['-Cllvm-args=-inline-call-penalty=15'] + (['-Crelocation-model=pie'] if pie else [])
        subprocess.run(rlib + ['--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + ['--crate-type=staticlib', '-Csave-temps', '-Clto=thin', '--extern',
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
                    fields = [[r['r_offset'], r['r_info_type']] for r in rel.iter_relocations()] if rel else []
                    sections[sec.name] = dict(body=sec.data().hex(), fields=fields)
                    if 'L1Map$LT$K$C$V$GT$6remove17h' in sec.name:
                        syms = elf.get_section(rel['sh_link'])
                        for r in rel.iter_relocations():
                            sym = syms.get_symbol(r['r_info_sym'])
                            name = sym.name or elf.get_section(sym['st_shndx']).name
                            if any(tag in name for tag in ('option..Option$LT$foundation_map_replay..Level',
                                                           'drop_in_place$LT$foundation_map_replay..Level')):
                                objects.append(option.extract(elf, idx, sec))
        obj, = objects
        if not pie:
            raw = bytes.fromhex(obj['body'])
            return dict(length=len(raw), sha256=sha(raw), first=obj['fields'][0], opcode=raw[0x26:0x28].hex())
        obj['helpers'] = [sections['.text.' + r['symbol'].removeprefix('.text.')] for r in obj['fields'][:6]]
        return obj


def place(obj, va, targets):
    body = bytearray.fromhex(obj['body'])
    links = []
    for (part, dest), field in zip(zip(SYMBOLS, targets, strict=True), obj['fields'], strict=True):
        k = field['offset']
        check(part in field['symbol'] and field['addend'] == -4 and body[k:k+4] == bytes(4), 'symbol')
        if field['kind'] == 9:
            check(dest == 0x1680cab and body[k-2:k] == b'\xff\x15', 'GOT')
            slot, = [s for s, t in v.slots.items() if t == dest]
            start = k - 2
        else:
            check(field['kind'] == 4 and body[k-1] == 0xe8, 'direct')
            slot, start = dest, k - 1
        struct.pack_into('<i', body, k, slot + field['addend'] - (va + k))
        links.append([start, k, slot, dest])
    return bytes(body), links


def helpers(obj, targets):
    for index, (addr, helper) in enumerate(zip(targets[:6], obj['helpers'], strict=True)):
        n = v.fde(addr)[0]
        src = bytes.fromhex(helper['body'])
        if index != 4:
            v.registered(addr, 'orderbook' if index == 3 else 'foundation')
        if index in (0, 3, 4, 5):
            check((len(src), n) == {0: (271, 602), 3: (1706, 742), 4: (992, 1030),
                                    5: (210, 243)}[index], 'helper extents')
            print(hex(addr), 'unequal extents, excluded', len(src), n, sha(src))
            continue
        dst = v.data('.text', addr, n)
        holes = set()
        for k, kind in helper['fields']:
            check(kind in (2, 4, 9) and 0 <= k <= n-4 and src[k:k+4] == bytes(4), 'helper field')
            holes.update(range(k, k+4))
        check(len(src) == n and all(k in holes or a == b for k, (a, b) in enumerate(zip(src, dst))),
              'helper text')
        print(hex(addr), n, 'matches outside', len(holes), 'relocation bytes')


def route(va, links):
    parents, call, slot, site = CALLERS[va]
    for parent in parents:
        ins = level.code(parent)
        v.expect(ins, call, f'call {va:#x}')
        v.expect(ins, call+5, f'cmp dword ptr [rsp + {slot:#x}], 2')
        check(call in v.reachable(parent, ins, [0]), 'caller reachability')
        i = ins[site]
        check(i.mnemonic == 'lea' and i.operands[1].mem.base == v.cs.x86.X86_REG_RIP, 'Location')
        loc = i.address + i.size + i.operands[1].mem.disp
        path = b'l1/src/book/level.rs'
        check(loc == 0x64a3508 and v.data('.rodata', level.relative[loc], len(path)) == path and
              v.data('.data.rel.ro', loc+8, 16) == struct.pack('<QII', len(path), 32, 54), 'book path')
        print(hex(parent), '+', hex(call), '->', hex(va), 'tag at', hex(slot), 'Location at', hex(site))
    ins = level.code(va)
    check(v.calls(ins) == {i: dest for i, _, _, dest in links} and v.resume == 0x63f0a50, 'call edges')
    check(v.pads(v.fde(va)[1]) == [(0x26e, 0x27e, 0x376, 0), (0x2dc, 0x2e4, 0x35e, 0),
                                    (0x380, 0x38a, 0x392, 1)], 'cleanup pads')
    check(set(ins) == v.reachable(va, ins, [0, 0x35e, 0x376, 0x392]), 'reachability')
    v.registered(0x1680cab, 'foundation')
    for off, text in [
        (0x1b, f'jno {va+0x34:#x}'), (0x1d, 'lea rsi, [r14 + 8]'),
        (0x2b, 'mov r15, qword ptr [r14 + 0x18]'), (0x2f, f'jmp {va+0x1d3:#x}'),
        (0x45, 'mov qword ptr [rbx], 2'), (0x4c, f'jmp {va+0x34a:#x}'),
        (0x7f, 'shl rax, 7'), (0x83, 'lea rax, [rax + rcx*8]'),
        (0x1d3, 'movabs rax, 0x8000000000000000'), (0x1dd, 'cmp qword ptr [r14], rax'),
        (0x1e0, 'sete al'), (0x1e3, 'cmp r15, 0x20'), (0x1e7, 'setb cl'),
        (0x1ea, 'and cl, al'), (0x1ef, f'jne {va+0x2f7:#x}'),
        (0x1fd, 'mov qword ptr [r14 + 8], 0'), (0x205, 'mov qword ptr [r14 + 0x18], 0'),
        (0x288, 'mov rcx, qword ptr [r14 + 8]'), (0x379, 'cmp dword ptr [rsp + 0x48], 2'),
        (0x37e, f'je {va+0x38a:#x}'),
    ]:
        v.expect(ins, off, text)
    check(v.data('.text', va+0x2e4, 19) == v.data('.text', va+0x361, 19), 'exceptional install')
    print(len(ins), 'instructions, compact stride 136, tree length < 32, both installs equal')


def replay(obj, controls):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('controls', controls)
    check(controls['length'] == 921 and controls['opcode'] == 'ff15' and
          controls['first']['kind'] == 9 and SYMBOLS[0] in controls['first']['symbol'], 'PIC control')
    blob, windows, records = bytearray(), [], []
    v.windows = {w['start']: w for w in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT/level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for va, targets in TARGETS.items():
            body, links = place(obj, va, targets)
            target = level.compare(va, body, [])
            level.unwind(va, obj)
            route(va, links)
            helpers(obj, targets)
            diffs = [k for k, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), target)) if a != b]
            print('unplaced differences', diffs)
            print('bindings', [[hex(k) for k in link] for link in links])
            print(f'{va:#x}..{va+len(body):#x}', len(body), sha(body), 'placed differences []')
            other, = [row for addr, row in TARGETS.items() if addr != va]
            for i in [0, 3, 5]:
                swapped = list(targets)
                swapped[i] = other[i]
                print('swap', hex(targets[i]), 'to', hex(other[i]), end=' ')
                v.reject('text', lambda: level.compare(va, place(obj, va, swapped)[0], []))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            for k in [x[1] for x in links] + [0x1b, 0x4c, 0x82, 0x1e6, 0x1e8, 0x28b, 0x368, 0x37d, 0x37e]:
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
                label=f'Price level removal with out-of-line tree operation ({va:#x})',
                target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, book callers, both map variants, matching CFI and LSDA',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
                evidence=REL+'/windows.json', relocations=None))
            records.append(dict(start=va, bindings=links, unplaced_differences=diffs, fde=v.index[va]))
            blob.extend(body)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs={
        str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in option.INPUTS},
        controls=controls, compiled=obj, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        obj = build()
        check(obj == build(), 'repeat build')
        controls = build(False)
        print('two builds equal, rlib -Crelocation-model=pie -Cllvm-args=-inline-call-penalty=15')
    else:
        saved = json.loads((HERE/'windows.json').read_bytes())
        obj, controls = saved['compiled'], saved['controls']
    for name, data in replay(obj, controls).items():
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    if args.register:
        option.REL, option.PREFIX = REL, PREFIX
        option.register()
