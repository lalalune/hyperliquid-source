"""MIT. RE-006 static comparison of the node #115 book user removal and retention specializations."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-user-remove-4ddf270'
PREFIX = 'node115-re006-user-remove-'
spec = importlib.util.spec_from_file_location('option', ROOT / 'research/work-items/RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)
level, v, check, sha = option.level, option.v, option.check, option.sha
INPUTS = [option.INPUTS[0], option.INPUTS[3], HERE / 'roots.rs']
REMOVE = [
    '11remove_tree', '16binary_search_by', '9from_iter',
    'btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop',
    '9wrap_copy', 'drop_in_place$LT$foundation_map_replay..Account', '_Unwind_Resume', '16panic_in_cleanup',
]
RETAIN = ['10retain_mut', '9from_iter', REMOVE[3], 'ExtractIf', REMOVE[5], 'ExtractIf',
          '9from_iter', REMOVE[3], '_Unwind_Resume']
INLINE = ['memcmp', REMOVE[1], '9remove_kv', REMOVE[2], REMOVE[3], REMOVE[4], *REMOVE[5:]]
COLLECT = ['12handle_error', 'malloc', '10dying_next', '10dying_next', REMOVE[5], '10dying_next',
           '21do_reserve_and_handle', 'map..IntoIter', REMOVE[7], 'map..IntoIter', REMOVE[7],
           'DropGuard', 'drop_in_place$LT$alloc..vec..Vec', REMOVE[7], '10dying_next', REMOVE[5],
           '10dying_next', '_Unwind_Resume', REMOVE[7], 'DropGuard', REMOVE[7], REMOVE[7], REMOVE[7]]


def collector_targets(account, iterator, guard, vec):
    panic, advance = 0x1680cab, 0x2442420
    return (0x141e264, 0x6355830, advance, advance, account, advance, 0x231e050,
            iterator, panic, iterator, panic, guard, vec, panic, advance, account,
            advance, 0x63f0a50, panic, guard, panic, panic, panic)


COLLECTORS = {
    0x234f350: collector_targets(0x243a250, 0x2481c40, 0x2433c50, 0x22ff020),
    0x2361ce0: collector_targets(0x243a2c0, 0x247ef10, 0x2433cb0, 0x22ff0d0),
}
# Destinations from the corresponding call sites in #115.
TARGETS = {
    **COLLECTORS,
    0x4ddf270: (0x51d71c0, 0x57f7bd0, 0x5ba5650, 0x52472e0, 0x580ccd0, 0x4dfb950, 0x63f0a50, 0x1680cab),
    0x4ddc580: (0x51d6460, 0x57f7bd0, 0x5b740b0, 0x524c780, 0x580ccd0, 0x4dfb880, 0x63f0a50, 0x1680cab),
    0x4de1240: (0x57f0a90, 0x5b740b0, 0x524c780, 0x51506d0, 0x4dfb880, 0x51506d0, 0x5b740b0, 0x524c780, 0x63f0a50),
    0x4de3340: (0x57f2020, 0x5ba5650, 0x52472e0, 0x51509f0, 0x4dfb950, 0x51509f0, 0x5ba5650, 0x52472e0, 0x63f0a50),
    0x2dcf030: (0x24c10a0, 0x234f350, 0x2471170, 0x239c260, 0x2e01020, 0x239c260, 0x234f350, 0x2471170, 0x63f0a50),
    0x2dcf3d0: (0x24c08f0, 0x2361ce0, 0x247dc00, 0x239c580, 0x2e010f0, 0x239c580, 0x2361ce0, 0x247dc00, 0x63f0a50),
    0x2dcb040: (0x64dfb50, 0x24c6ea0, 0x26e0140, 0x234f350, 0x2471170, 0x24da350, 0x2e01020, 0x63f0a50, 0x1680cab),
    0x2dcc500: (0x64dfb50, 0x24c6ea0, 0x26e0540, 0x2361ce0, 0x247dc00, 0x24da350, 0x2e010f0, 0x63f0a50, 0x1680cab),
}
INLINED = {
    0x2dcb040: ((0x23e33b0,), 0x258, 0x40, 0x243a250),
    0x2dcc500: ((0x23e3680,), 0x448, 0x30, 0x243a2c0),
}
EARLY = {0x2dcf030: 0x2425d20, 0x2dcf3d0: 0x2425870}
FILTERS = {0x4de1240: 0x5942dc0, 0x4de3340: 0x5943f40, **EARLY}
CALLERS = {
    0x4ddf270: ((0x58f40f0, 0x58f46b0), 0x278, 0x38, 0x5957df0),
    0x4ddc580: ((0x58f43e0, 0x58f49a0), 0x258, 0x40, 0x5957d20),
}


def replace(text, orig, new):
    check(text.count(orig) == 1, orig)
    return text.replace(orig, new)


def build(invariant_check=True, inline=False, collect=False, reserve=True):
    allocator, mymap, roots = [p.read_text() for p in INPUTS]
    main = allocator.split('#[allow(dead_code)]')[0] + '''
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(foundation_map_replay::dispose as fn(_));
    std::hint::black_box(foundation_map_replay::remove as fn(_,_) -> _);
    std::hint::black_box(foundation_map_replay::clean as fn(_,_) -> _);
}
'''
    mymap = replace(mymap, '#[inline]\n    fn demote_if_small', '#[inline(always)]\n    fn demote_if_small')
    invariant = '''
            // SAFETY: take replaces only the Large payload. Collection owns
            // the detached tree and has no access to this exclusive borrow.
            unsafe { std::hint::assert_unchecked(matches!(self, Self::Large(_))); }'''
    install = '''
            let dst = self as *mut Self;
            let _install = Install { dst, rows: std::mem::ManuallyDrop::new(rows) };
            // SAFETY: the exclusive borrow spans this whole scope. take
            // left the empty tree live. Install replaces it even on unwind.
            unsafe {
                if let Self::Large(old) = &mut *dst {
                    std::ptr::drop_in_place(old);
                }
            }
'''
    mymap = replace(mymap, '*self = Self::Small(std::mem::take(tree).into_iter().collect());',
                    'let rows = std::mem::take(tree).into_iter().collect();' +
                    (invariant if invariant_check else '') + install)
    if not inline:
        mymap = replace(mymap, 'Self::Large(tree) => tree.remove(key),',
                        'Self::Large(tree) => remove_tree(tree, key),')
    mymap += '''
#[inline(never)]
fn remove_tree<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> {
    tree.remove(key)
}

impl<K: Ord, V> L1Map<K,V> {
    pub fn retain<F>(&mut self, mut keep: F) where F: FnMut(&K, &mut V) -> bool {
        match self {
            Self::Small(rows) => rows.retain_mut(|(key, value)| keep(key, value)),
            Self::Large(rows) => rows.retain(keep),
        }
        self.demote_if_small(MIN_TREE_LEN);
    }
}
// After taking the tree, install the new rows on both exits of its destructor.
struct Install<K,V> {
    dst: *mut L1Map<K,V>,
    rows: std::mem::ManuallyDrop<VecDeque<(K,V)>>,
}
impl<K,V> Drop for Install<K,V> {
    fn drop(&mut self) {
        // SAFETY: created only while owning the destination exclusively,
        // with its previous tree payload dropped before this guard runs.
        unsafe { self.dst.write(L1Map::Small(std::mem::ManuallyDrop::take(&mut self.rows))) }
    }
}
'''
    if collect and reserve:
        roots += """
pub fn space(a: &mut Vec<u8>, b: &mut Vec<u64>, c: &mut Vec<u128>, n: usize) {
    a.reserve(n);
    b.reserve(n);
    c.reserve(n);
}
"""
        keep = '    std::hint::black_box(foundation_map_replay::clean'
        main = replace(main, keep, '    std::hint::black_box(foundation_map_replay::space as fn(_,_,_,_));\n' + keep)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source)
        flags = option.FLAGS + ['-Ccodegen-units=4' if collect else '-Ccodegen-units=8']
        rlib = flags + ['-Cllvm-args=-inline-call-penalty=25', '-Crelocation-model=pie']
        subprocess.run(rlib + ['--crate-type=rlib', '--crate-name=foundation_map_replay', 'roots.rs'],
                       check=True, cwd=out)
        subprocess.run(flags + ['--crate-type=staticlib', '-Csave-temps', '-Clto=thin', '--extern',
                                'foundation_map_replay=libfoundation_map_replay.rlib', 'main.rs'],
                       check=True, cwd=out)
        sections = {}
        objects = {}
        for path in sorted(out.glob('main.foundation_map_replay*.o')):
            with path.open('rb') as f:
                elf = v.ELFFile(f)
                for idx, sec in enumerate(elf.iter_sections()):
                    if not sec.name.startswith('.text.'):
                        continue
                    rel = elf.get_section_by_name('.rela' + sec.name)
                    fields = [[r['r_offset'], r['r_info_type']] for r in rel.iter_relocations()] if rel else []
                    sections[sec.name] = dict(body=sec.data().hex(), fields=fields)
                    if collect:
                        if 'SpecFromIter' in sec.name and 'alloc..vec..Vec$LT$T$GT$' in sec.name:
                            check(not objects, 'multiple Vec collectors')
                            objects['collector'] = option.extract(elf, idx, sec)
                        continue
                    for op in ('remove', 'retain'):
                        if 'L1Map$LT$K$C$V$GT$6'+op+'17h' in sec.name:
                            check(op not in objects, 'ambiguous symbol')
                            objects[op] = option.extract(elf, idx, sec)
        if collect:
            return objects['collector']
        check(set(objects) == {'remove', 'retain'}, 'missing operation')
        if not invariant_check:
            return {op: [len(b), sha(b)] for op, obj in objects.items()
                    for b in [bytes.fromhex(obj['body'])]}
        for op, obj in objects.items():
            first = int(inline and op == 'remove')
            count = first + (6 if op == 'remove' else 5)
            obj['helpers'] = [sections['.text.' + r['symbol'].removeprefix('.text.')]
                              for r in obj['fields'][first:count]]
        return objects


def variants():
    objects = build()
    objects['inline'] = build(inline=True)['remove']
    objects['collector'] = build(inline=True, collect=True)
    return objects


def place(obj, va, targets):
    body = bytearray.fromhex(obj['body'])
    links = []
    symbols = RETAIN if va in FILTERS else INLINE if va in INLINED else REMOVE
    if va in COLLECTORS:
        symbols = COLLECT
    for (part, dest), field in zip(zip(symbols, targets, strict=True), obj['fields'], strict=True):
        k = field['offset']
        check(part in field['symbol'] and field['addend'] == -4 and body[k:k+4] == bytes(4), 'symbol')
        if part == 'memcmp':
            check(field['symbol'] == part and field['kind'] == 9 and dest == 0x64dfb50
                  and body[k-3:k].hex() == '4c8b2d', 'memcmp load')
            start, slot = k - 3, dest
        elif field['kind'] == 9:
            check(dest in (0x1680cab, 0x141e264, 0x6355830) and body[k-2:k] == b'\xff\x15', 'GOT')
            slot, = [s for s, t in v.slots.items() if t == dest]
            start = k - 2
        else:
            check(field['kind'] == 4 and body[k-1] == 0xe8, 'direct')
            slot, start = dest, k - 1
        struct.pack_into('<i', body, k, slot + field['addend'] - (va + k))
        links.append([start, k, slot, dest])
    return bytes(body), links


def helpers(obj, targets, filtering):
    if targets[0] == 0x64dfb50:
        targets = targets[1:]
        sizes = [(455, 455), (348, 348), (774, 880), (194, 203), (566, 566), (589, 202)]
        collector = 2
    elif filtering:
        size = 880 if targets[1] in (0x234f350, 0x2361ce0) else 783
        sizes = [(1516, 1516), (774, size), (194, 203), (796, 796), (589, 202)]
        collector = 1
    else:
        sizes = [(366, 717), (455, 455), (774, 783), (194, 203), (566, 566), (589, 202)]
        collector = 2
    for index, (addr, helper) in enumerate(zip(targets[:len(sizes)], obj['helpers'], strict=True)):
        n = v.fde(addr)[0]
        src = bytes.fromhex(helper['body'])
        if index != collector:
            v.registered(addr, 'l1-shared' if filtering and index in (0, 3) else 'foundation')
        check((len(src), n) == sizes[index], 'helper extents')
        if len(src) != n:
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


def filter_route(va, links):
    parent = FILTERS[va]
    caller = level.code(parent)
    if va in EARLY:
        save, address, store, set_arg, load, call = 'r12', 0xf9, 0x101, 0x3ab, 0x3b0, 0x3b8
        slot, setup = 0x90, 'lea rsi, [rsp + 8]'
    else:
        save, address, store, set_arg, load, call = 'r14', 0x149, 0x150, 0x2bf, 0x2c2, 0x2ca
        slot, setup = 0xa0, 'mov rsi, rsp'
    for k, op in [(0x11, f'mov {save}, rsi'), (0x14, 'mov rax, qword ptr [rsi + 0xe8]'),
                  (address, f'lea rax, [{save} + 0xe8]'), (store, f'mov qword ptr [rsp + {slot:#x}], rax'),
                  (set_arg, setup), (load, f'mov rdi, qword ptr [rsp + {slot:#x}]'),
                  (call, f'call {va:#x}')]:
        v.expect(caller, k, op)
    check({address, store, call} <= v.reachable(parent, caller, [0]), 'filter caller')
    print(hex(parent), '+', hex(call), '->', hex(va), 'map +0xe8')
    ins = level.code(va)
    check(v.calls(ins) == {i: dest for i, _, _, dest in links} and v.resume == 0x63f0a50, 'filter calls')
    check(v.pads(v.fde(va)[1]) == [(0x15f, 0x167, 0x37d, 0), (0x349, 0x352, 0x37b, 0)], 'filter pads')
    check(set(ins) == v.reachable(va, ins, [0, 0x37b, 0x37d]), 'filter reachability')
    for k, op in [(0x2b, f'jno {va+0x97:#x}'), (0xb1, 'cmp rax, 0x20'), (0xb5, 'setb dl'),
                  (0xbd, f'jne {va+0x369:#x}'), (0x1fb, 'cmp qword ptr [rsp + 0xd0], r14'),
                  (0x203, f'je {va+0x29e:#x}'), (0x29c, f'jne {va+0x220:#x}'),
                  (0x2a8, 'cmp rax, 0x20'), (0x2ac, 'setb dl'), (0x2b4, f'jne {va+0x369:#x}'),
                  (0x362, 'movups xmmword ptr [rbx + 0x10], xmm1'), (0x366, 'movups xmmword ptr [rbx], xmm0'),
                  (0x38e, 'movups xmmword ptr [rbx + 0x10], xmm1'), (0x392, 'movups xmmword ptr [rbx], xmm0')]:
        v.expect(ins, k, op)
    print(len(ins), 'instructions, both thresholds, ordinary and exceptional 32-byte installs')


def inline_route(va, ins, links):
    rela = v.elf.get_section_by_name('.rela.dyn')
    sym = v.elf.get_section(rela['sh_link'])
    ref, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64dfb50]
    check(ref['r_info_type'] == 6 and ref['r_addend'] == 0 and
          sym.get_symbol(ref['r_info_sym']).name == 'memcmp', 'GLOB_DAT')
    load = ins[0x61]
    check(load.operands[1].mem.base == v.cs.x86.X86_REG_RIP and
          load.address + load.size + load.operands[1].mem.disp == 0x64dfb50, 'memcmp slot')
    for k, op in [(0x2d, f'jno {va+0x105:#x}'), (0xb0, 'mov edx, 0x14'), (0xb8, 'call r13'),
                  (0x158, 'cmp qword ptr [rsp + 0x110], rax'), (0x1a2, 'imul rax, rcx, 0x70'),
                  (0x273, 'cmp rax, 0x20'), (0x277, 'setb dl'), (0x284, f'jne {va+0x3cd:#x}'),
                  (0x292, 'mov qword ptr [r13 + 8], 0'), (0x29a, 'mov qword ptr [r13 + 0x18], 0'),
                  (0x446, 'cmp qword ptr [rsp + 0x20], rax'), (0x44b, f'je {va+0x457:#x}')]:
        v.expect(ins, k, op)
    check(v.calls({k: i for k, i in ins.items() if k != 0xb8}) ==
          {i: dest for i, _, _, dest in links[1:]} and v.resume == 0x63f0a50, 'inline calls')
    check(v.pads(v.fde(va)[1]) == [(0x302, 0x317, 0x439, 0), (0x32f, 0x339, 0x420, 0),
                                    (0x44d, 0x457, 0x45f, 1)], 'inline pads')
    check(set(ins) - v.reachable(va, ins, [0, 0x420, 0x439, 0x45f]) == {0xdc}
          and ins[0xdc].mnemonic == 'nop', 'inline reachability')
    check(v.data('.text', va+0x339, 20) == v.data('.text', va+0x423, 20), 'inline install')
    v.registered(0x1680cab, 'foundation')
    print(len(ins), 'instructions, one padding NOP, memcmp 20 via 0x64dfb50, both installs equal')


def route(va, links):
    parents, call, slot, cleanup = (INLINED if va in INLINED else CALLERS)[va]
    for parent in parents:
        ins = level.code(parent)
        if parent != 0x23e3680:
            v.registered(parent, 'orderbook')
        if va in INLINED:
            v.expect(ins, 0x31 if parent == 0x23e3680 else 0x2b, 'mov r14, qword ptr [r13 + 0xe8]')
        v.expect(ins, call, f'call {va:#x}')
        v.expect(ins, call+5, 'movabs rax, 0x8000000000000000')
        v.expect(ins, call+15, f'cmp qword ptr [rsp + {slot:#x}], rax')
        v.expect(ins, call+20, f'je {parent+call+32:#x}')
        v.expect(ins, call+27, f'call {cleanup:#x}')
        check({call, call+27} <= v.reachable(parent, ins, [0]), 'caller reachability')
        print(hex(parent), '+', hex(call), '->', hex(va), 'tag at', hex(slot), 'cleanup', hex(cleanup))
    ins = level.code(va)
    if va in INLINED:
        return inline_route(va, ins, links)
    check(v.calls(ins) == {i: dest for i, _, _, dest in links} and v.resume == 0x63f0a50, 'call edges')
    check(v.pads(v.fde(va)[1]) == [(0x18d, 0x19c, 0x2b1, 0), (0x1ab, 0x1b3, 0x299, 0),
                                    (0x2c5, 0x2cf, 0x2d7, 1)], 'cleanup pads')
    check(set(ins) == v.reachable(va, ins, [0, 0x299, 0x2b1, 0x2d7]), 'reachability')
    v.registered(0x1680cab, 'foundation')
    for off, text in [
        (0x17, 'movabs r12, 0x8000000000000000'), (0x2a, f'jno {va+0xc0:#x}'),
        (0x30, 'lea r15, [r14 + 8]'), (0x41, 'mov rax, qword ptr [r14 + 0x18]'),
        (0x45, 'cmp qword ptr [r14], r12'), (0x4b, 'cmp rax, 0x20'), (0x4f, 'setb dl'),
        (0x57, f'jne {va+0x246:#x}'), (0x65, 'mov qword ptr [r14 + 8], 0'),
        (0x6d, 'mov qword ptr [r14 + 0x18], 0'), (0xcb, 'cmp rax, 1'),
        (0xd1, 'mov qword ptr [rbx], r12'), (0xd4, f'jmp {va+0x284:#x}'),
        (0x101, 'imul rax, rcx, 0x70'), (0x105, 'mov rbp, qword ptr [rsi + rax + 0x18]'),
        (0x1de, 'mov qword ptr [r14 + 0x10], rcx'), (0x1f0, 'mov qword ptr [r14 + 0x18], r13'),
        (0x2be, 'cmp qword ptr [rsp + 8], rax'), (0x2c3, f'je {va+0x2cf:#x}'),
    ]:
        v.expect(ins, off, text)
    check(v.data('.text', va+0x1b3, 19) == v.data('.text', va+0x29c, 19), 'exceptional install')
    print(len(ins), 'instructions, compact stride 112, tree length < 32, both installs equal')


def landing_pads(lsda):
    # The earlier short-table reader only loads 40 bytes. This object has 96.
    data = bytes.fromhex(lsda)
    check(data[:5] == bytes.fromhex('ff9b590152'), 'collector exception header')
    values = iter(data[5:5+82])
    def uleb():
        result = 0
        for shift in range(0, 35, 7):
            b = next(values)
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError('invalid LSDA integer')
    rows = []
    for _ in range(14):
        start, size, pad, action = [uleb() for _ in range(4)]
        rows.append([start, size, pad, action])
    check(next(values, None) is None, 'collector LSDA size')
    return rows


def collector_route(va, obj, links):
    ins = level.code(va)
    rows = landing_pads(obj['lsda'])
    check(v.calls(ins) == {i: dest for i, _, _, dest in links}, 'collector calls')
    check(set(ins) == v.reachable(va, ins, [0] + [r[2] for r in rows]), 'collector reachability')
    for k, op in [(0x13, 'mov r15, qword ptr [rsi + 0x40]'), (0x17, 'imul rsi, r15, 0x70'),
                  (0x1b, f'movabs rax, {((2**63-1)//112):#x}'), (0x25, 'cmp r15, rax'),
                  (0x28, f'jbe {va+0x34:#x}'), (0x3a, f'je {va+0x57:#x}'),
                  (0xfb, 'imul rcx, r12, 0x70'), (0x160, 'imul rdx, rcx, 0x58'),
                  (0x27f, 'mov ecx, 8'), (0x284, 'mov r8d, 0x70')]:
        v.expect(ins, k, op)
    parents = (0x2dcb040, 0x2dcf030) if va == 0x234f350 else (0x2dcc500, 0x2dcf3d0)
    for parent, k in [(parents[0], 0x312), (parents[1], 0x135), (parents[1], 0x31f)]:
        v.expect(level.code(parent), k, f'call {va:#x}')
    print(len(ins), 'instructions, 112-byte allocation, exception rows', rows)


def replay(objects, controls):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('controls', controls)
    check(controls['remove'][0] == 755 and controls['retain'][0] == 925, 'invariant control')
    check(controls['specialized'][0] == 864, 'reserve control')
    blob, windows, records = bytearray(), [], []
    v.windows = {w['start']: w for w in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT/level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        for va, targets in TARGETS.items():
            filtering = va in FILTERS
            obj = objects['retain' if filtering else 'inline' if va in INLINED else 'remove']
            if va in COLLECTORS:
                obj = objects['collector']
            body, links = place(obj, va, targets)
            target = level.compare(va, body, [])
            level.unwind(va, obj)
            if va in COLLECTORS:
                collector_route(va, obj, links)
            else:
                (filter_route if filtering else route)(va, links)
                helpers(obj, targets, filtering)
            diffs = [k for k, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), target)) if a != b]
            print('unplaced differences', diffs)
            print('bindings', [[hex(k) for k in link] for link in links])
            print(f'{va:#x}..{va+len(body):#x}', len(body), sha(body), 'placed differences []')
            other, = [row for addr, row in TARGETS.items() if addr != va and (addr in FILTERS) == filtering
                      and (addr in EARLY) == (va in EARLY) and (addr in INLINED) == (va in INLINED)
                      and (addr in COLLECTORS) == (va in COLLECTORS)]
            for i in range(len(targets)):
                if targets[i] == other[i]:
                    continue
                swapped = list(targets)
                swapped[i] = other[i]
                print('swap', hex(targets[i]), 'to', hex(other[i]), end=' ')
                v.reject('text', lambda: level.compare(va, place(obj, va, swapped)[0], []))
            v.reject('extent', lambda: level.compare(va, body[:-1], []))
            offsets = ([0x2b, 0xb4, 0xb7, 0x203, 0x29c, 0x2ab, 0x2ae, 0x362, 0x392] if filtering else
                       [0x2a, 0x4e, 0x51, 0xd1, 0x104, 0x109, 0x1f3, 0x2ae, 0x2c3])
            if va in INLINED:
                offsets = [0x2d, 0xb1, 0xb9, 0x158, 0x1a5, 0x276, 0x279, 0x436, 0x44b]
            if va in COLLECTORS:
                offsets = [0x1a, 0x1d, 0x28, 0x3a, 0xfb, 0x163, 0x280, 0x286]
            for k in [x[1] for x in links] + offsets:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: level.compare(va, bad, []))
            v.reject('LSDA', lambda: level.unwind(va, dict(obj, lsda='00'+obj['lsda'][2:])))
            frame = bytearray.fromhex(obj['frame'])
            frame[21] ^= 1
            v.reject('CFI', lambda: level.unwind(va, dict(obj, frame=frame.hex())))
            label = 'Book user map filter' if filtering else 'Per-user cancellation map removal'
            windows.append(dict(
                id=PREFIX+f'{va:x}', component='orderbook', target='node115', start=va, end=va+len(body),
                label=f'{label} and demotion ({va:#x})',
                target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, book callers, both map variants, matching CFI and LSDA',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(body)),
                evidence=REL+'/windows.json', relocations=None))
            if va in COLLECTORS:
                windows[-1].update(dependency='rust-alloc', label=f'Book user tree to Vec collector ({va:#x})',
                                   source_kind='Rust 1.95.0 sysroot ThinLTO rebuild',
                                   boundary_basis='Complete #115 FDE, book use sites, matching CFI and LSDA')
            records.append(dict(start=va, bindings=links, unplaced_differences=diffs, fde=v.index[va]))
            blob.extend(body)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs={
        (REL+'/roots.rs' if p.parent == HERE else str(p.relative_to(ROOT))): sha(p.read_bytes())
        for p in INPUTS},
        controls=controls, compiled=objects, records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        obj = variants()
        check(obj == variants(), 'repeat build')
        controls = build(False)
        raw = bytes.fromhex(build(inline=True, collect=True, reserve=False)['body'])
        controls['specialized'] = [len(raw), sha(raw)]
        print('two builds equal, rlib -Crelocation-model=pie -Cllvm-args=-inline-call-penalty=25')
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
