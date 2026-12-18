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
PREFIX = 'node115-re006-level-remove-direct-'
VA = 0x2dc9800
spec = importlib.util.spec_from_file_location('option', HERE.parent / 'RE-006-level-option-2ddd410/verify.py')
option = importlib.util.module_from_spec(spec)
spec.loader.exec_module(option)
level, v, check, sha = option.level, option.v, option.check, option.sha
# Name fragment, target binding. Direct destinations are target-derived.
CALLS = [
    ('16binary_search_by', 0x24c8ac0), ('9remove_kv', 0x26df950),
    ('9wrap_copy', 0x24df610), ('9from_iter', 0x2343820),
    ('drop_in_place$LT$alloc..collections..btree..map..IntoIter', 0x2480ed0),
    ('drop_in_place$LT$foundation_map_replay..Level', 0x2dda220),
    ('_Unwind_Resume', 0x63f0a50), ('16panic_in_cleanup', 0x1680cab),
]


def replace(text, orig, new):
    check(text.count(orig) == 1, orig)
    return text.replace(orig, new)


def build(penalty=15):
    allocator, main, roots, mymap = [p.read_text() for p in option.INPUTS]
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
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        for name, source in [('main', main), ('roots', roots), ('mymap', mymap)]:
            (out / (name + '.rs')).write_text(source)
        flags = option.FLAGS + ['-Ccodegen-units=4']
        rlib = flags + ([f'-Cllvm-args=-inline-call-penalty={penalty}'] if penalty else [])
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
        if penalty != 15:
            raw = bytes.fromhex(obj['body'])
            return dict(penalty=penalty, length=len(raw), sha256=sha(raw), cleanup=obj['fields'][-3]['symbol'])
        obj['helpers'] = [sections['.text.' + r['symbol'].removeprefix('.text.')] for r in obj['fields'][:6]]
        return obj


def place(obj):
    body = bytearray.fromhex(obj['body'])
    links = []
    for (part, dest), field in zip(CALLS, obj['fields'], strict=True):
        k = field['offset']
        check(part in field['symbol'] and field['addend'] == -4 and body[k:k+4] == bytes(4), 'symbol')
        if field['kind'] == 9:
            check(dest == 0x1680cab and body[k-2:k] == b'\xff\x15', 'GOT')
            slot, = [s for s, t in v.slots.items() if t == dest]
            start = k - 2
        else:
            check(field['kind'] == 4 and body[k-1] == 0xe8, 'direct')
            slot, start = dest, k - 1
        struct.pack_into('<i', body, k, slot + field['addend'] - (VA + k))
        links.append([start, k, slot, dest])
    return bytes(body), links


def helpers(obj):
    for (_, addr), helper in zip(CALLS[:6], obj['helpers'], strict=True):
        n = v.fde(addr)[0]
        src = bytes.fromhex(helper['body'])
        if addr != 0x2480ed0:
            v.registered(addr, 'orderbook' if addr in (0x24c8ac0, 0x2343820) else 'foundation')
        gaps = {0x2343820: (1706, 742), 0x2480ed0: (992, 1030), 0x2dda220: (210, 243)}
        if addr in gaps:
            check((len(src), n) == gaps[addr], 'helper extents')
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


def route(links):
    parent = 0x23d0600
    caller = level.code(parent)
    v.expect(caller, 0x1cba, f'call {VA:#x}')
    v.expect(caller, 0x1cbf, 'cmp dword ptr [rsp + 0x1d0], 2')
    check(0x1cba in v.reachable(parent, caller, [0]), 'caller reachability')
    for off, path, line, col in [(0x1777, b'l1/src/book/book_orders.rs', 137, 44),
                                 (0x1f96, b'l1/src/book/level.rs', 32, 54)]:
        i = caller[off]
        check(i.mnemonic == 'lea' and i.operands[1].mem.base == v.cs.x86.X86_REG_RIP, 'Location')
        loc = i.address + i.size + i.operands[1].mem.disp
        check(v.data('.rodata', level.relative[loc], len(path)) == path and
              v.data('.data.rel.ro', loc+8, 16) == struct.pack('<QII', len(path), line, col), 'book path')
        print(hex(parent), hex(off), hex(loc), path.decode(), line, col)
    check(v.pads(v.fde(VA)[1]) == [(0x355, 0x36a, 0x480, 0), (0x3ee, 0x3fb, 0x468, 0),
                                    (0x48a, 0x492, 0x49a, 1)], 'cleanup pads')
    ins = level.code(VA)
    check(v.calls(ins) == {i: dest for i, _, _, dest in links} and v.resume == 0x63f0a50, 'call edges')
    check(set(ins) == v.reachable(VA, ins, [0, 0x468, 0x480, 0x49a]), 'reachability')
    v.registered(0x1680cab, 'foundation')
    for off, text in [
        (0x24, 'je 0x2dc98e1'), (0x87, 'jb 0x2dc98e1'), (0xab, 'jmp 0x2dc9c54'),
        (0xe1, 'mov qword ptr [rsp], 2'), (0xe9, 'mov r15, qword ptr [r14 + 0x18]'),
        (0xed, 'jmp 0x2dc9aba'),
        (0x483, 'cmp qword ptr [rsp], 2'), (0x488, 'je 0x2dc9c92'),
        (0x48d, 'call 0x2dda220'), (0x495, 'call 0x63f0a50'),
        (0x1b, 'jno 0x2dc9893'), (0x5d, 'setl r11b'), (0x61, 'setg r10b'),
        (0xa4, 'mov qword ptr [rbx], 2'), (0x120, 'shl rax, 7'),
        (0x124, 'lea rax, [rax + rcx*8]'), (0x237, 'dec r15'),
        (0x2ba, 'movabs rax, 0x8000000000000000'), (0x2c4, 'cmp qword ptr [r14], rax'),
        (0x2c7, 'sete al'), (0x2ca, 'cmp r15, 0x20'), (0x2ce, 'setb cl'),
        (0x2d1, 'and cl, al'), (0x2d3, 'cmp cl, 1'), (0x2d6, 'jne 0x2dc9c0e'),
        (0x2e4, 'mov qword ptr [r14 + 8], 0'), (0x2ec, 'mov qword ptr [r14 + 0x18], 0'),
        (0x37a, 'mov rcx, qword ptr [r14 + 8]'), (0x402, 'mov qword ptr [r14 + 0x10], 0')
    ]:
        v.expect(ins, off, text)
    check(v.data('.text', VA+0x3fb, 19) == v.data('.text', VA+0x46b, 19), 'exceptional install')
    print(len(ins), 'instructions, signed tree keys, compact stride 136, tree length < 32, both installs equal')


def replay(obj, controls):
    v.image = (ROOT/level.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('controls', controls)
    check([r['length'] for r in controls] == [1177, 1071], 'controls')
    sibling = json.loads((HERE.parent/'RE-006-level-remove-2dcb770/windows.json').read_bytes())
    other = bytes.fromhex(sibling['compiled']['body'])
    check(sha(other) == controls[0]['sha256'] and other[:0x483] == bytes.fromhex(obj['body'])[:0x483],
          'sibling control')
    check('option..Option' in controls[0]['cleanup'] and CALLS[5][0] in controls[1]['cleanup'],
          'cleanup controls')
    print('unlinked sibling prefix identical through +0x482, cleanup diverges at +0x483')
    v.windows = {w['start']: w for w in json.loads((ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']}
    with (ROOT/level.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        level.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        body, links = place(obj)
        target = level.compare(VA, body, [])
        level.unwind(VA, obj)
        route(links)
        helpers(obj)
        diffs = [k for k, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), target)) if a != b]
        print('unplaced differences', diffs)
        print('bindings', [[hex(k) for k in link] for link in links])
        print(f'{VA:#x}..{VA+len(body):#x}', len(body), sha(body), 'placed differences []')
        wrong = bytearray(body)
        struct.pack_into('<i', wrong, 0x48e, 0x2ddd410 - (VA + 0x492))
        print('sibling cleanup substitution', end=' ')
        v.reject('text', lambda: level.compare(VA, wrong, []))
        v.reject('extent', lambda: level.compare(VA, body[:-1], []))
        for k in [x[1] for x in links] + [0x5e, 0x123, 0x2cd, 0x2cf, 0x37d, 0x472, 0x487, 0x488]:
            bad = bytearray(body)
            bad[k] ^= 1
            print(f'flip {k:#x}', end=' ')
            v.reject('text', lambda: level.compare(VA, bad, []))
        v.reject('LSDA', lambda: level.unwind(VA, dict(obj, lsda='00'+obj['lsda'][2:])))
        frame = bytearray.fromhex(obj['frame'])
        frame[21] ^= 1
        v.reject('CFI', lambda: level.unwind(VA, dict(obj, frame=frame.hex())))
    window = dict(id=PREFIX+'2dc9800', component='orderbook', target='node115', start=VA, end=VA+len(body),
                  label='Level map removal, demotion and direct Level cleanup',
                  target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 FDE, book caller, two map variants, matching CFI and LSDA',
                  source=dict(path=REL+'/bodies.bin', encoding='binary', offset=0, body_sha256=sha(body)),
                  evidence=REL+'/windows.json', relocations=None)
    result = dict(target=dict(path=level.TARGET, sha256=v.SHA), inputs={
        str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in option.INPUTS},
        controls=controls, compiled=obj, bindings=links, unplaced_differences=diffs, windows=[window])
    return {'windows.json': (json.dumps(result, indent=2)+'\n').encode(), 'bodies.bin': body}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        obj = build()
        check(obj == build(), 'repeat build')
        controls = [build(None), build(16)]
        print('two builds equal, rlib -Cllvm-args=-inline-call-penalty=15')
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
