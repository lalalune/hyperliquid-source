"""#115 orderbook level conversions. Only the independently built probes run."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-level-conversion-2343820'
PREFIX = 'node115-re006-level-conversion-'
TARGET = 'artifacts/node/115/hl-node'
RANGE = PACKETS / 'RE-006-node115-priority-range/crate'
TREE = PACKETS / 'RE-006-i3915-orderbook-vecdeque-btree-wave6'
SEARCH = 0x24c8ac0
# Enclosing order paths, call offsets, entry, demotion, promotion, sort, vector drop.
PATHS = [
    (0x23ebea0, 0x23e1, 0x2db9e30, 0x236ca30, 0x23aee20, 0x4f3e4e0, 0x242f5d0),
    (0x23f0a80, 0x2875, 0x2db1040, 0x2343820, 0x23b41d0, 0x4f44440, 0x24307e0),
]


def load(packet):
    spec = importlib.util.spec_from_file_location(packet, PACKETS / packet / 'verify.py')
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


v = load('RE-006-node115-whole-orderbook-proof')
check, sha = v.check, v.digest


def word(buf, at):
    return struct.unpack_from('<I', buf, at)[0]


def record(buf, at):
    return buf[at:at + 4 + word(buf, at)]


def extract(out, tree):
    pattern = ('*node115_orderbook_vecdeque_btree_w6*.rcgu.o' if tree
               else 'map_probe-*.foundation_map_replay-*.rcgu.o')
    results = {}
    for path in (out / 'release/deps').glob(pattern):
        with path.open('rb') as file:
            obj = v.ELFFile(file)
            refs = obj.get_section_by_name('.rela.eh_frame')
            if not refs:
                continue
            syms = obj.get_section(refs['sh_link'])
            frame = obj.get_section(refs['sh_info']).data()
            locs = {syms.get_symbol(r['r_info_sym'])['st_shndx']: r['r_offset']
                    for r in refs.iter_relocations()
                    if r['r_info_type'] == 2 and r['r_addend'] == 0}
            for idx, off in locs.items():
                if not isinstance(idx, int):
                    continue
                sec = obj.get_section(idx)
                name = sec.name
                if not name.startswith('.text.'):
                    continue
                if tree and 'FromIterator' in name and sec.data_size == 435:
                    role = 'promote'
                elif not tree and 'SpecFromIter' in name and sec.data_size == 742:
                    role = 'demote'
                elif not tree and 'binary_search_by' in name and sec.data_size == 357:
                    role = 'search'
                else:
                    continue
                check(role not in results, 'duplicate specialization')
                rel = obj.get_section_by_name('.rela' + name)
                fields = []
                if rel:
                    table = obj.get_section(rel['sh_link'])
                    for r in rel.iter_relocations():
                        sym = table.get_symbol(r['r_info_sym'])
                        symbol = sym.name or obj.get_section(sym['st_shndx']).name
                        fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], symbol])
                exc = '.gcc_except_table.' + name[6:]
                lsda = obj.get_section_by_name(exc)
                if lsda:
                    check(locs[obj.get_section_index(exc)] == off + 9, 'LSDA relocation')
                cie = off - 4 - word(frame, off - 4)
                results[role] = dict(symbol=name, body=sec.data().hex(), sha256=sha(sec.data()),
                                     fields=fields, cie=record(frame, cie).hex(),
                                     frame=record(frame, off - 8).hex(),
                                     lsda=lsda.data().hex() if lsda else '')
    check(set(results) == ({'promote'} if tree else {'demote', 'search'}), 'specializations')
    return results


def build():
    result = {}
    for tree, base in [(False, RANGE), (True, TREE)]:
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
            env = dict(os.environ, CARGO_BUILD_JOBS='4', CARGO_NET_OFFLINE='true',
                       CARGO_TARGET_DIR=tmp)
            crate = 'node115-orderbook-vecdeque-btree-w6'
            flags = ['-p', crate, '--bin', crate] if tree else ['--bin', 'map-probe']
            emit = [] if tree else ['--emit=obj,link']
            subprocess.run(['cargo', '+1.95.0', 'rustc', *flags, '--release', '--offline',
                            '--locked', '--', *emit, '-C', 'save-temps'],
                           env=env, cwd=base, check=True)
            result.update(extract(Path(tmp), tree))
    return result


def unwind(va, obj):
    cie, frame, lsda = (bytes.fromhex(obj[k]) for k in ('cie', 'frame', 'lsda'))
    addr = v.index[va]
    f = v.data('.eh_frame', addr, 4 + word(v.data('.eh_frame', addr, 4), 0))
    c = addr + 4 - word(f, 4)
    tc = v.data('.eh_frame', c, len(cie))
    table = v.fde(va)[1]
    check(bool(table) == bool(lsda), 'augmentation')
    if table:
        check(tc[:19] + tc[23:] == cie[:19] + cie[23:], 'personality CIE')
        ptr = c + 19 + struct.unpack_from('<i', tc, 19)[0]
        check(v.data('.gcc_except_table', table, len(lsda)) == lsda, 'LSDA')
        check(relative[ptr] == 0x5cad7b0, 'personality')
        print('personality', hex(relative[ptr]), 'LSDA', hex(table), lsda.hex())
    else:
        check(tc == cie, 'CIE')
    start = 21 if table else 17
    check(frame[:4] == f[:4] and frame[12:17] == f[12:17] and frame[start:] == f[start:], 'CFI')
    print(f'FDE {addr:#x} CIE {c:#x} frame padding delta {len(frame)-len(f)}')


def code(va):
    return v.decode(va, v.data('.text', va, v.fde(va)[0]))


def route(row):
    parent, site, entry, demote, promote, _, _ = row
    v.expect(code(parent), site, f'call {entry:#x}')
    v.registered(entry, 'foundation')
    ins = code(entry)
    reached = v.reachable(entry, ins, [0])
    for k, text in [(0x2f, 'cmp rax, 0x20'), (0x33, 'setb dl'),
                    (0xaf, f'call {demote:#x}'), (0x115, 'call 0x2480ed0'),
                    (0x148, f'call {SEARCH:#x}'), (0x14d, 'test rax, rax'),
                    (0x150, f'je {entry+0x1e2:#x}'),
                    (0x156, 'cmp qword ptr [r15 + 0x18], 0x3f'),
                    (0x15b, f'jbe {entry+0x1e2:#x}'), (0x196, f'call {promote:#x}')]:
        v.expect(ins, k, text)
        check(k in reached, 'entry reachability')
    print(f'{parent:#x}+{site:#x} -> {entry:#x} -> {demote:#x}, {SEARCH:#x}, {promote:#x}')


def place(va, obj, role, row):
    raw = bytes.fromhex(obj['body'])
    check(sha(raw) == obj['sha256'], 'object digest')
    got = {'handle_error': 0x141e264, '_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30,
           'panic_in_cleanup': 0x1680cab, 'handle_alloc_error': 0x141e251, 'driftsort_main': row[5]}
    direct = {'dying_next': 0x244a820, 'do_reserve_and_handle': 0x231e050,
              '4drop17h': 0x2480ed0, 'drop_in_place': row[6] if role == 'promote' else 0x2302fb0,
              'insertion_sort_shift_left': 0x26cac90, '_Unwind_Resume': v.resume,
              'SpecFromIter': None, 'bulk_push': None}
    placed, bindings, masks = bytearray(raw), [], []
    for k, kind, add, symbol in obj['fields']:
        check(add == -4 and raw[k:k+4] == bytes(4), 'relocation addend')
        if kind == 9:
            check(raw[k-2:k] == b'\xff\x15', 'GOTPCREL')
            dest, = [addr for name, addr in got.items() if name in symbol]
            field, = [g for g, ref in v.slots.items() if ref == dest]
        else:
            check(kind == 4 and raw[k-1] == 0xe8, 'PLT32')
            dest, = [addr for name, addr in direct.items() if name in symbol]
            field = dest
        if dest is None:
            masks.append(dict(offset=k, width=4, kind=kind, addend=add))
            continue
        if dest not in (0x2480ed0, v.resume):
            v.registered(dest, 'foundation')
        struct.pack_into('<i', placed, k, field + add - (va + k))
        bindings.append([k, field, dest])
    check([m['offset'] for m in masks] == ([45, 237] if role == 'promote' else []), 'mask set')
    check(len(bindings) == dict(search=0, demote=13, promote=10)[role], 'placement count')
    return bytes(placed), bindings, masks


def compare(va, body, masks):
    check(len(body) == v.fde(va)[0], 'extent')
    captured = v.data('.text', va, len(body))
    skip = {j for m in masks for j in range(m['offset'], m['offset'] + 4)}
    check(all(x == y or k in skip for k, (x, y) in enumerate(zip(body, captured))), 'text')
    return captured


def replay(objects):
    global relative
    v.image = (ROOT / TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'node digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    catalogue = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']
    v.windows = {w['start']: w for w in catalogue}
    windows, records, blob = [], [], bytearray()
    with (ROOT / TARGET).open('rb') as file:
        v.elf = v.ELFFile(file)
        v.index = v.unwind_index()
        v.slots, v.resume = v.bindings()
        relative = {s: a for s, i, a in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
        tasks = [(SEARCH, 'search', PATHS[0])]
        for row in PATHS:
            route(row)
            tasks.extend([(row[3], 'demote', row), (row[4], 'promote', row)])
        for va, role, row in tasks:
            obj = objects[role]
            print(f'{role} {va:#x} unlinked {obj["sha256"]}')
            body, bindings, masks = place(va, obj, role, row)
            captured = compare(va, body, masks)
            unwind(va, obj)
            ins = code(va)
            calls = v.calls(ins)
            check(len(calls) == len(obj['fields']), 'call count')
            for k, field, dest in bindings:
                check(calls[k - (2 if field != dest else 1)] == dest, 'call binding')
            if role == 'search':
                v.expect(ins, 0x3c, 'setl al')
                v.expect(ins, 0x8b, 'cmovg rsi, rax')
                v.expect(ins, 0x83, 'lea r10, [r10 + rsi*8]')
                flips = [7, 0x3d, 0x81]
            elif role == 'demote':
                v.expect(ins, 0x22, f'movabs rax, {((1 << 63)-1)//136:#x}')
                v.expect(ins, 0x1ba, 'cmp rdx, 2')
                v.expect(ins, 0x220, 'add r13, 0x88')
                flips = [0x24, 0x1bd, 0x223]
            else:
                v.expect(ins, 0x67, 'mov edi, 0x5e8')
                v.expect(ins, 0x147, 'cmp rsi, 0x15')
                unresolved = [calls[k] for k in (0x2c, 0xec)]
                check([v.fde(t)[0] for t in unresolved] == [1035, 2677], 'child extents')
                check(unresolved == ([0x2351290, 0x1d33ec0] if va == 0x23aee20 else
                                     [0x2347e70, 0x1cf6810]), 'observed calls')
                print('unresolved calls', [hex(t) for t in unresolved])
                v.reject('text', lambda: compare(va, body, []))
                flips = [0x68, 0x14a]
            diff = [i for i, (a, b) in enumerate(zip(body, captured)) if a != b]
            before = [i for i, (a, b) in enumerate(zip(bytes.fromhex(obj['body']), captured)) if a != b]
            print('unlinked differences', before, 'placed differences', diff)
            print('placed', sha(body), 'target', sha(captured), 'length', len(body))
            print('bindings', [[hex(x) for x in r] for r in bindings])
            v.reject('extent', lambda: compare(va, body[:-1], masks))
            for k in flips + [b[0] for b in bindings]:
                bad = bytearray(body)
                bad[k] ^= 1
                print(f'flip {k:#x}', end=' ')
                v.reject('text', lambda: compare(va, bad, masks))
            bad_frame = bytearray.fromhex(obj['frame'])
            bad_frame[12] ^= 1
            v.reject('CFI', lambda: unwind(va, dict(obj, frame=bad_frame.hex())))
            if obj['lsda']:
                bad_obj = dict(obj, lsda='00' + obj['lsda'][2:])
                v.reject('LSDA', lambda: unwind(va, bad_obj))
            path = REL + '/windows.json'
            ref = dict(path=path, pointer=['records', len(records), 'relocations']) if masks else None
            end = va + len(body)
            records.append(dict(start=va, end=end, role=role, source_offset=len(blob),
                                source_body_sha256=sha(body), bindings=bindings, calls=calls,
                                relocations=masks, unlinked_differences=before, placed_differences=diff))
            if role == 'promote':
                # Both are already in the differing-callees shard.
                v.registered(va, 'orderbook')
                blob.extend(body)
                continue
            label = dict(search='VecDeque::binary_search_by', demote='Vec::from_iter(BTreeMap::IntoIter)')[role]
            windows.append(dict(id=PREFIX + f'{va:x}', component='orderbook', dependency='rust-alloc',
                                target='node115', start=va, end=end,
                                label=f'Orderbook 136-byte price-level rows, {label} at {va:#x}',
                                target_body_sha256=sha(captured), source_kind='sysroot-crate rebuild',
                                boundary_basis='Complete node #115 FDE, entry callers and CFI checked',
                                source=dict(path=REL + '/bodies.bin', encoding='binary',
                                            offset=len(blob), body_sha256=sha(body)),
                                evidence=path, relocations=ref))
            blob.extend(body)
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for base in (RANGE, TREE)
              for pat in ('*.rs', 'Cargo.lock', 'Cargo.toml') for p in sorted(base.rglob(pat))
              if 'target' not in p.relative_to(base).parts}
    result = dict(target=dict(path=TARGET, sha256=v.SHA), inputs=inputs, objects=objects,
                  records=records, windows=windows)
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True) + '\n').encode(), 'bodies.bin': blob}


def register():
    path = PACKETS / 'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    reg.main()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        objects = build()
        check(objects == build(), 'double build')
    else:
        objects = json.loads((HERE / 'windows.json').read_text())['objects']
    for fname, data in replay(objects).items():
        if args.write:
            (HERE / fname).write_bytes(data)
        check((HERE / fname).read_bytes() == data, fname)
    if args.register:
        register()
