"""Compare OpenOrderTracker, Relationships, Half and TwapTrigger readers in the static node #115 ELF."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
BASE = ITEMS/'RE-008-alt-pair-contexts'
REL = 'research/work-items/RE-006-open-orders-1a90990'
sys.path.insert(0, str(ITEMS/'RE-006-twap-seq-1846b90'))
from tracker import (SHA, SHARD, Target, byte_windows_io, census, check, datum, equal,
                     flip, helper, key, known, load, reject, sha, unwind, word)

BOOK = ITEMS/'RE-008-alt-exchange-book-records'
PARENTS = [(0x1aa5b70, 0x19c5200, 0x1abd6f0),
           (0x30786b0, 0x32642d0, 0x32c1970),
           (0x48d3360, 0x4a73e70, 0x4b4e780)]


def order_calls(t, row):
    a, *parents = row
    for parent in parents:
        w = known(t, parent)
        check(w['component'] == 'orderbook' and 'OrderCore' in w['label'], 'OrderCore')
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        calls = [pos-parent for pos, size, op, arg in md.disasm_lite(t.code(parent), parent)
                 if op == 'call' and size == 5 and arg == hex(a)]
        equal(calls, [0x332, 0x1525])
        print('OrderCore', hex(parent), *[hex(parent+i) for i in calls], 'to', hex(a))


# Reader, enclosing FDE, two calls and the field in the enclosing record.
ROWS = [(0x1a90990, 0x1929ae0, 0x192a32b, 0x192b080, 0x5ca949),
        (0x304b7e0, 0x32daf90, 0x32db40d, 0x32dc49d, 0x79520c),
        (0x4b413c0, 0x4b21510, 0x4b21d5b, 0x4b22ab0, 0x910545)]


def callers(t, row):
    a, parent, first, second, field = row
    label = b'open_order_tracker'
    equal(t.read('.rodata', field, len(label)), label)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges, hits = [], []
    for pos, size, op, arg in md.disasm_lite(t.code(parent), parent):
        if op == 'call' and size == 5 and arg == hex(a):
            edges.append(pos)
        if op == 'lea' and 'rip' in arg:
            delta, = struct.unpack('<i', t.read('.text', pos+size-4, 4))
            if pos+size+delta == field:
                hits.append(pos)
    equal(edges, [first, second])
    equal(len(hits), 1)
    print('parent', hex(parent), hex(t.frames[parent]['end']), 'calls', *map(hex, edges),
          'field', hex(hits[0]), hex(field), label)


def tables(t, obj, fn, ix, base, a):
    offsets = [0, 900, 972, 1872] + ([1944] if len(fn[1]) == 5932 else [1904, 1920])
    if len(fn[1]) == 2890:
        offsets = [0, 900, 972, 988]
    if len(fn[1]) in (1838, 1911, 3130):
        offsets = [0, 900, 972]
    if len(fn[1]) == 232:
        offsets = [0, 32]
    equal(obj.bytes(ix), bytes(offsets[-1]))
    equal(len(obj.relocs[ix]), offsets[-1]//4)
    for start, end in zip(offsets, offsets[1:]):
        out = bytearray()
        for i in range(start, end, 4):
            k, sym, ad = obj.relocs[ix][i]
            equal((k, sym['st_shndx'], sym['st_value']), (2, fn[3], 0))
            value = a+ad-base-i
            check(a <= base+start+value < a+len(fn[1]), 'dispatch bounds')
            out.extend(struct.pack('<i', value))
        ref = t.read('.rodata', base+start, end-start)
        equal(out, ref)
        for i in range(0, len(out), 4):
            reject(equal, flip(out, i), ref)
        print('table', hex(base+start), len(out)//4, sha(out))


def drop_gap(t, symbol, dest, role):
    fn = t.functions[symbol]
    raw, ref = fn[1], t.code(dest)
    print('gap', role, symbol, hex(dest), len(raw), len(ref), sha(raw), sha(ref))
    if role == 'vec_drop':
        mask = {i+j for i, k, _, _ in fn[2] for j in range(4) if k in (2, 4, 9)}
        diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y and i not in mask]
        equal((len(raw), len(ref), len(diff)), (260, 260, 128))
        print('unequal outside RELA', diff)
    else:
        expected = {'hash_drop': (151, 156), 'map_drop': (204, 205),
                    'result_drop': (276, 280 if dest == 0x300a3a0 else 277)}
        equal((len(raw), len(ref)), expected[role])



def plain_frame(t, obj, fn, a):
    eh, = [i for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame']
    data = obj.bytes(eh)
    pc, = [o for o, (k, s, ad) in obj.relocs[eh].items() if (k, s['st_shndx'], ad) == (2, fn[3], 0)]
    ci = pc-4-word(data, pc-4)
    cie = data[ci:ci+4+word(data, ci)]
    f = t.frames[a]
    p, c = f['fde'], f['cie']
    equal(f['lsda'], None)
    equal(cie, t.read('.eh_frame', c, len(cie)))
    frame = bytearray(data[pc-8:pc-4+word(data, pc-8)])
    equal(word(frame, 12), len(fn[1]))
    struct.pack_into('<Ii', frame, 4, p+4-c, a-p-8)
    ref = t.read('.eh_frame', p, word(t.read('.eh_frame', p, 4))+4)
    equal(frame, ref)
    reject(equal, flip(ref, 12), frame)
    print('visitor CIE', hex(c), cie.hex(), 'FDE', hex(p), ref.hex())


def cleanup(t, roles):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for name in ('map_drop', 'result_drop', 'bucket'):
        a = roles[name]
        code = t.code(a)
        edges, products = [], []
        for pos, size, op, arg in md.disasm_lite(code, a):
            if op in ('call', 'jmp') and 'rip' in arg:
                delta, = struct.unpack('<i', t.read('.text', pos+size-4, 4))
                edges.append(pos+size+delta)
            elif op == 'call' and size == 5:
                edges.append(int(arg, 0))
            elif op == 'imul':
                products.append(int(arg.split(', ')[-1], 0))
        wanted = ['vec_drop', 'free', 'free', 'resume'] if name == 'bucket' else [
            'free', 'vec_drop', 'free', 'add', 'free', 'resume', 'bucket', 'resume', 'cleanup']
        equal(products, [112, 112])
        equal(edges, [roles[key] for key in wanted])
        print('cleanup', name, hex(a), products, *map(hex, edges))


def place(t, obj, fn, a, column, bindings):
    name, raw, fields, idx, offset = fn
    equal((offset, obj.bytes(idx)), (0, raw))
    equal(len(raw), len(t.code(a)))
    print('function', hex(a), hex(a+len(raw)), name)
    if len(raw) in (200, 206, 232, 282):
        plain_frame(t, obj, fn, a)
    else:
        unwind(t, obj, fn, a)
    out = bytearray(raw)
    mask = set()
    for i, k, sym, ad in fields:
        symbol = key(obj, sym).removeprefix('unlikely.')
        if symbol not in bindings:
            role, values = t.labels[len(raw), i]
            dest = values[column]
            bindings[symbol] = role, dest
            if role in ('tables', 'field_table', 'key_tables'):
                tables(t, obj, fn, sym['st_shndx'], dest, a)
            elif k == 2 and role != 'display':
                datum(t, obj, sym, dest, role)
            elif role == 'half_result' or (role in ('half_drop', 'level_drop', 'deque', 'tree')
                                           and not t.exchange):
                raw_gap = t.functions[symbol][1]
                ref = t.code(dest)
                expected = {'half_result': (182, 185 if t.exchange else 276),
                            'half_drop': (116, 208), 'level_drop': (116, 208),
                            'deque': (581, 297), 'tree': (320, 96)}
                equal((len(raw_gap), len(ref)), expected[role])
                equal(known(t, dest)['component'], 'foundation')
                print('gap', role, hex(dest), len(raw_gap), len(ref), sha(raw_gap), sha(ref))
            elif role == 'relationship_result' and column == 1:
                child = t.functions[symbol]
                ref = t.code(dest)
                equal((len(child[1]), len(ref)), (87, 87))
                child_mask = {i+j for i, _, _, _ in child[2] for j in range(4)}
                diff = {i for i, (x, y) in enumerate(zip(child[1], ref)) if x != y}
                equal(diff-child_mask, {32, 33})
                equal(child[1][31:35], bytes.fromhex('488b7f10'))
                equal(ref[31:36], bytes.fromhex('4883c710e9'))
                equal(dest+40+struct.unpack_from('<i', ref, 36)[0], 0x3025e80)
                print('helper gap', hex(dest), sha(child[1]), sha(ref), sorted(diff))
            elif role in ('hash_drop', 'vec_drop', 'map_drop', 'result_drop'):
                drop_gap(t, symbol, dest, role)
            else:
                helper(t, symbol, dest, role, k)
            print('bind', role, symbol)
        role, dest = bindings[symbol]
        check(k in (2, 4, 9) and out[i:i+4] == bytes(4), 'RELA field')
        if k == 4:
            check(raw[i-1] in (0xe8, 0xe9), 'branch')
        check(ad == -4 or (role in ('tables', 'key_tables') and ad in (896, 968, 1868, 1900)), 'addend')
        mask.update(range(i, i+4))
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, role, hex(dest))
    equal(len(mask), len(fields)*4)
    ref = t.code(a)
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\0', ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', out, i)[0]+8)
        reject(equal, bad, ref)
    for i in range(len(out)):
        reject(equal, flip(bytes(out), i), ref)
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    check(set(diff) <= mask, 'unmasked diff')
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), len(raw)-len(diff)


def register(changes):
    check(HERE == ROOT/REL, 'packet path')
    path = ITEMS/'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, 'node115-re006-open-orders-'
    reg.PINNED += ('addresses.txt', 'relationships.txt', 'triggers.txt', 'halves.txt', 'paths.txt', 'orders.py', 'offline.log')
    reg.main()
    byte_windows_io.replace_windows(ROOT, changes)


def compare(t, book, first, second, blob, changes, metrics):
    path = 'relationships.txt' if book else 'addresses.txt'
    base = BOOK if book else BASE
    rows = PARENTS if book else ROWS
    t.labels = {}
    for line in (HERE/path).read_text().splitlines():
        role, extent, off, *values = line.split()
        equal(len(values), len(rows))
        t.labels[int(extent), int(off, 16)] = role, [int(s, 16) for s in values]
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((base/'census.json').read_bytes())['windows']}
    files = load(first, book)
    for f, g in zip(files, load(second, book), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'object pair')
    print('16 paired post-ThinLTO objects equal')
    objs = [census.Obj(f) for f in files]
    by_name = {fn[0]: (o, fn) for o in objs for fn in o.funcs}
    t.functions = {name: fn for name, (_, fn) in by_name.items()}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    label, extent = ('Relationships', 5730) if book else ('OpenOrderTracker', 5932)
    (obj, fn), = [(o, f) for o in objs for f in o.funcs if len(f[1]) == extent
                  and label in f[0]]
    symbols = {i: key(obj, s) for i, _, s, _ in fn[2]}
    if book:
        equal(symbols[0x1a8], symbols[0x59c])
        check('VecVisitor' in symbols[0x1a8] and 'Oid' in symbols[0x1a8], 'children')
        edge = 0xd5b
    else:
        equal(symbols[0x599], symbols[0x909])
        check('UserData' in symbols[0x599], 'map element')
        edge = 0xd13
    child, seq = by_name[symbols[edge]]
    check('visit_seq' in seq[0] and label in seq[0], 'visitor')
    equal((len(fn[2]), len(seq[1]), len(seq[2])), (81, 671, 10) if book else (78, 200, 6))
    for column, (a, *_) in enumerate(rows):
        if book:
            order_calls(t, rows[column])
        else:
            callers(t, rows[column])
        t.exchange = column == 1
        equal(sha(fn[1]), old[a]['body_sha256'])
        equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
        bindings = {}
        out, n = place(t, obj, fn, a, column, bindings)
        b = bindings[seq[0]][1]
        more, count = place(t, child, seq, b, column, bindings)
        print('visitor confirmation', hex(b), count, len(more), known(t, b)['id'])
        if book:
            field_obj, field_fn = by_name[symbols[0x94e]]
            equal(len(field_fn[1]), 232)
            match = bindings[field_fn[0]][1]
            body, raw_count = place(t, field_obj, field_fn, match, column, bindings)
            base_table = dict(bindings.values())['field_table']
            dests = [base_table+d-match for d in struct.unpack('<8i', t.read('.rodata', base_table, 32))]
            equal(dests, [27, 214, 214, 214, 214, 119, 66, 158])
            equal(body[:5], bytes.fromhex('ffca83fa07'))
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            for start, end, alias in [(27, 66, b'cps'), (66, 119, b'sibling'),
                                      (119, 158, b'parent'), (158, 214, b'children')]:
                cmps = [op for op in md.disasm(body[start:end], match+start) if op.mnemonic == 'cmp']
                equal(bytes(op.operands[1].imm for op in cmps), alias)
                if start != 27:
                    equal([op.operands[0].mem.disp for op in cmps], list(range(len(alias))))
                print('alias', hex(match+start), alias)
            print('field confirmation', hex(match), raw_count, len(body), dests)
        equal(len(bindings), len(t.labels))
        by_role = dict(bindings.values())
        equal(len(by_role), len(bindings))
        if book:
            for tag in 'cps':
                equal(t.read('.rodata', by_role[tag], 1), tag.encode())
        else:
            cleanup(t, by_role)
            reject(cleanup, t, dict(by_role, vec_drop=by_role['bucket']))
            owner, bucket = by_name[symbols[0x1672]]
            equal(len(bucket[1]), 86)
            placed, raw = place(t, owner, bucket, by_role['bucket'], column, bindings)
            print('bucket confirmation', hex(by_role['bucket']), raw, len(placed))
            equal(len(bindings), len(t.labels))
            equal(t.rel[by_role['expected']], by_role['user_to_data']+12)
            literal = b'user_to_datastruct OpenOrderTracker with 1 element'
            equal(t.read('.rodata', by_role['user_to_data'], len(literal)), literal)
        store_row(blob, changes, metrics, shard, base, label, a, fn, out, n, b, count)
    if book:
        markets(t, by_name, old, shard, blob, changes, metrics, half=False)
        markets(t, by_name, old, shard, blob, changes, metrics, half=True)


def store_row(blob, changes, metrics, shard, base, label, a, fn, out, n, b, count):
    src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
    prior = shard[a].get('prior_candidate', shard[a])
    equal(prior['evidence'], str(base.relative_to(ROOT))+'/census.json')
    equal(prior['source']['body_sha256'], sha(fn[1]))
    equal(prior['target_body_sha256'], sha(out))
    w = dict(component='orderbook', target='node115', start=a, end=a+len(out),
             id=prior['id'], label=prior['label'], prior_candidate=prior,
             target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
             evidence=REL+'/windows.json', relocations=None,
             boundary_basis=f'Complete #115 {label} FDE, CFI, LSDA and rustc 1.95.0 '
                            'post-ThinLTO STT_FUNC with target-assisted ELF placement')
    check(shard[a] in (prior, w), 'prior candidate')
    changes[w['id']] = w
    metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=n, placed_equal=len(out),
                        fields=len(fn[2]), visitor=b, visitor_raw_equal=count))
    blob.extend(out)


def check_path(t, column, a, market, half):
    paths = [ln.split() for ln in (HERE/'paths.txt').read_text().splitlines()
             if int(ln.split()[-1], 16) == a]
    equal(sorted(map(len, paths)), [11, 11] if half else [11, 13])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    tracker, offset = [(0x1909810, 0x26c), (0x1c0a6c0, 0x26c), (0x3235f10, 0x26e),
                       (0x3135b00, 0x26e), (0x48fa0e0, 0x26c), (0x48d49d0, 0x26c)][column]
    for label, *path in paths:
        equal(label, market)
        values = list(map(lambda x: int(x, 16), path))
        if half:
            tracker = [0x1850600, 0x19fd1b0, 0x2fd7260, 0x3072f70, 0x4827e70, 0x4b0cef0][column]
            equal(tracker, values[0])
            edges = []
        else:
            edges = [(tracker, tracker+offset-1, values[0])]
        edges.extend((values[i], values[i+1], values[i+2]) for i in range(0, len(values)-2, 2))
        parent = values[-2]
        role = 'SideMap' if half else 'WaitingTwap'
        check(role in known(t, parent)['label'], role)
        sites = (0x2a2, 0x6c8) if half else (0x4a7, 0x1065)
        edges.extend((parent, parent+off, a) for off in sites)
        for start, site, dest in edges:
            op, = [(op, arg) for pos, size, op, arg in md.disasm_lite(t.code(start), start)
                   if pos == site and size == 5]
            check(op[0] in ('call', 'jmp') and int(op[1], 0) == dest, 'path')
        print(role, market, hex(tracker), *path)


def markets(t, by_name, old, shard, blob, changes, metrics, half):
    if half:
        name, length, file = 'Half', 3130, 'halves.txt'
        addresses = [0x18ddae0, 0x19fa340, 0x326f4a0, 0x33204b0, 0x4a70d20, 0x4bea210]
        callees = [(0x71b, 206), (0x167, 1911)]
    else:
        name, length, file = 'TwapTrigger', 2890, 'triggers.txt'
        addresses = [0x18c4df0, 0x1b3c0d0, 0x31e6fe0, 0x3356f80, 0x49cba40, 0x4af1510]
        callees = [(0x73e, 282), (0x13b, 1838)]
    t.labels = {}
    for line in (HERE/file).read_text().splitlines():
        role, extent, off, *values = line.split()
        equal(len(values), 6)
        t.labels[int(extent), int(off, 16)] = role, [int(s, 16) for s in values]
    for column, a in enumerate(addresses):
        market = 'Spot' if column in (0, 2, 4 if half else 5) else 'Perp'
        check_path(t, column, a, market, half)
        t.exchange = column in (2, 3)
        (obj, fn), = [(o, f) for o, f in by_name.values() if len(f[1]) == length
                      and name in f[0] and market+'Market' in f[0]]
        symbols = {i: key(obj, s).removeprefix('unlikely.') for i, _, s, _ in fn[2]}
        equal(sha(fn[1]), old[a]['body_sha256'])
        equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
        equal(len(fn[2]), 56 if half else 55)
        bindings = {}
        out, n = place(t, obj, fn, a, column, bindings)
        for offset, size in callees:
            owner, sub = by_name[symbols[offset]]
            equal(len(sub[1]), size)
            dest = bindings[sub[0]][1]
            if offset == callees[0][0]:
                b = dest
                check('visit_seq' in sub[0] and market+'Market' in sub[0], 'byte sequence')
            elif column % 2:
                continue
            more, raw = place(t, owner, sub, dest, column, bindings)
            if offset == callees[0][0]:
                count = raw
            print('confirmation', hex(dest), raw, len(more), known(t, dest)['id'])
        equal(len(bindings), len(t.labels)-((6 if half else 5) if column % 2 else 0))
        roles = dict(bindings.values())
        if half:
            equal(roles['any_num'], 0x64e29e8 if market == 'Spot' else 0x64e3520)
            equal(t.read('.rodata', roles['levels'], 6), b'levels')
        else:
            equal(roles['any_num'], 0x64e28f0 if market == 'Spot' else 0x64e41b8)
            equal(t.read('.rodata', roles['p'], 1), b'p')
            equal(t.read('.rodata', roles['a'], 1), b'a')
        store_row(blob, changes, metrics, shard, BOOK, name, a, fn, out, n, b, count)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs', 'l/src/trackers.rs', 'l/src/pairs.rs'):
        print(path, sha((BASE/'harness'/path).read_bytes()))
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs'):
        print(BOOK.name, path, sha((BOOK/'harness'/path).read_bytes()))
    t = Target()
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        s = t.elf.get_section_by_name(section)
        t.sections[section] = s['sh_addr'], s.data()
    t.rel = {a: d for a, i, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if i == 8}
    blob, changes, metrics = bytearray(), {}, []
    compare(t, False, args.first, args.second, blob, changes, metrics)
    compare(t, True, args.third, args.fourth, blob, changes, metrics)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[],
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.generate:
            (HERE/name).write_bytes(data)
        equal((HERE/name).read_bytes(), data)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    print('rejected all per-byte flips, shifted operands, short/long extents and changed dispatch cells')
    if args.register:
        register(changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('third', type=Path)
    parser.add_argument('fourth', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
