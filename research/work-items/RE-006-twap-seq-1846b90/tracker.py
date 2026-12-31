"""Static comparison of the MessagePack TwapTracker decoder and byte-sequence visitor."""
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
BASE = ITEMS/'RE-008-alt-walked-map-decoders'
REL = 'research/work-items/RE-006-twap-seq-1846b90'
PREFIX = 'node115-re006-twap-seq-'
sys.path.insert(0, str(ITEMS/'RE-008-alt-state-decoders'))
import census
sys.path.insert(0, str(ITEMS/'RE-006-i3915-twap-link'))
from verify import SHA, SHARD, Target, byte_windows_io, check, equal, flip, reject, sha, word

# Decoder, enclosing caller, two incoming sites, field string, market.
ROWS = [
    (0x1909810, 0x1850600, 0x18520d0, 0x18bb4aa, 0x5cb2d4, 'Spot'),
    (0x1c0a6c0, 0x19fd1b0, 0x19fd53e, 0x19fe83d, 0x5ca0ba, 'Perp'),
    (0x48d49d0, 0x4827e70, 0x4829940, 0x488c0fa, 0x910ee6, 'Spot'),
    (0x48fa0e0, 0x4b0cef0, 0x4b0d27e, 0x4b0e57d, 0x90fd70, 'Perp'),
]
OTHER = ITEMS/'RE-008-alt-exchange-book-records'
EXCHANGE = [
    (0x3135b00, 0x3072f70, 0x30732fe, 0x30745fd, 0x794a73, 'Perp'),
    (0x3235f10, 0x2fd7260, 0x2fd8d42, 0x304342a, 0x795ba0, 'Spot'),
]
GOT = {'free': (0x635de30, '_rjem_sdallocx'), 'utf8': (0x16815e0, 'from_utf8'),
       'cleanup': (0x1680cab, 'panic_in_cleanup'), 'sub': (0x1681e40, 'panic_const_sub_overflow'),
       'add': (0x1681da0, 'panic_const_add_overflow')}
GAPS = {'waiting_tree': (1049, 1065), 'state_tree': (1049, 1065), 'slice_drop': (918, 308)}


def callers(t, row):
    a, caller, first, second, literal, market = row
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    name = b'spot_twap_tracker' if market == 'Spot' else b'twap_trackerperp_to_annotation'
    equal(t.read('.rodata', literal, len(name)), name)
    hits = []
    for parent, site in [(caller, first), (caller if market == 'Perp' else second-42, second)]:
        code = t.code(parent)
        for pos, size, op, arg in md.disasm_lite(code, parent):
            if pos == site:
                check(op in ('call', 'jmp') and size == 5 and int(arg, 0) == a, 'caller')
                print('caller', hex(parent), hex(site), op, hex(a))
                break
        else:
            raise ValueError('no edge')
    for pos, size, op, arg in md.disasm_lite(t.code(caller), caller):
        if op == 'lea' and 'rip' in arg and pos+size+struct.unpack(
                '<i', t.read('.text', pos+size-4, 4))[0] == literal:
            hits.append(hex(pos))
    equal(len(hits), 2)
    print(market, hits, hex(literal), name)


def load(root, exchange):
    deps = root/('release/deps' if exchange else 'x86_64-unknown-linux-gnu/release/deps')
    exe = deps.parent/'alt_state_decode_bin'
    linked, = [p for p in deps.glob('alt_state_decode_bin-*') if p.samefile(exe)]
    files = sorted(deps.glob(linked.name+'.alt_state_decode-*.rcgu.o.rcgu.o'))
    equal(len(files), 16)
    return files


def key(obj, s):
    return s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')


def unwind(t, obj, fn, a):
    eh, = [i for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame']
    data = obj.bytes(eh)
    refs = obj.relocs[eh]
    pc, = [o for o, (k, s, ad) in refs.items() if (k, s['st_shndx'], ad) == (2, fn[3], 0)]
    kind, exc, add = refs[pc+9]
    ix = exc['st_shndx']
    equal((kind, add, obj.sections[ix].name), (2, 0, '.gcc_except_table.'+fn[0]))
    lsda = obj.bytes(ix)
    check(lsda and not obj.relocs[ix], 'LSDA relocations')
    cie_off = pc-4-word(data, pc-4)
    def record(off):
        return bytearray(data[off:off+4+word(data, off)])
    cie, frame = record(cie_off), record(pc-8)
    equal(word(frame, 12), len(fn[1]))
    f = t.frames[a]
    p, c, table = f['fde'], f['cie'], f['lsda']
    equal(t.rel[0x64efa28], 0x5cad7b0)
    k, personality, addend = refs[cie_off+19]
    check(k == 2 and addend == 0 and 'rust_eh_personality' in key(obj, personality), 'personality')
    equal(known(t, 0x5cad7b0)['raw_equal_bytes'], len(t.code(0x5cad7b0)))
    struct.pack_into('<i', cie, 19, 0x64efa28-c-19)
    equal(cie, t.read('.eh_frame', c, len(cie)))
    struct.pack_into('<Ii', frame, 4, p+4-c, a-p-8)
    struct.pack_into('<i', frame, 17, table-p-17)
    ref = t.read('.eh_frame', p, word(t.read('.eh_frame', p, 4))+4)
    delta = len(frame)-len(ref)
    equal(frame, ref)
    equal(lsda, t.read('.gcc_except_table', table, len(lsda)))
    reject(equal, flip(lsda, 1), t.read('.gcc_except_table', table, len(lsda)))
    reject(equal, flip(ref, 17), frame[:len(ref)])
    print('CIE', hex(c), cie.hex(), 'FDE', hex(p), ref.hex(), 'padding delta', delta,
          'LSDA', hex(table), lsda.hex())


def tables(t, obj, fn, ix, base, a):
    ranges = [(0, 900), (900, 972)]
    if len(fn[1]) in (6828, 6832):
        ranges.append((972, 992))
    n = ranges[-1][1]
    equal(obj.bytes(ix), bytes(n))
    equal(len(obj.relocs[ix]), n//4)
    for start, end in ranges:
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


def known(t, va):
    w = t.coverage[va]
    code = t.code(va)
    equal((len(code), sha(code)), (w['bytes'], w['target_body_sha256']))
    return w


def datum(t, obj, s, dest, role):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    if obj.sections[ix].name.startswith('.rodata'):
        off = s['st_value']
        size = s['st_size'] or len(data)
        if role.startswith('key_'):
            equal(obj.sections[ix]['sh_entsize'], 16)
            size = 16
        raw = data[off:off+size]
        check(raw, 'empty literal')
        equal(raw, t.read('.rodata', dest, len(raw)))
        print('literal', role, hex(dest), raw.hex())
        return
    equal(s['st_value'], 0)
    off, = obj.relocs[ix]
    k, ptr, ad = obj.relocs[ix][off]
    equal(k, 1)
    target = t.rel[dest+off]
    equal([i for i in range(0, len(data), 8) if dest+i in t.rel], [off])
    if role == 'vtable':
        equal((off, len(data), target, ad), (24, 32, 0x5c4f180, 0))
        check('Expected3fmt' in ptr.name, 'Expected vtable')
        equal(known(t, target)['raw_equal_bytes'], 23)
        path = b'Expected::fmt'
    else:
        equal(off, 0)
        pos = ptr['st_value']+ad
        length = word(data, 8)
        path = obj.bytes(ptr['st_shndx'])[pos:pos+length]
        equal(len(path), length)
        if role.startswith('loc'):
            equal(word(data, 16), int(role[3:]))
            crate, suffix = (('serde_core-1.0.229', 'serde_core/src/de/value.rs')
                             if role == 'loc1096' else ('rmp-serde-1.3.0', 'rmp-serde/src/decode.rs'))
            check(path.endswith((crate+'/'+suffix.split('/', 1)[1]).encode()), 'vendor file')
            path = ('/home/ubuntu/hl/code_Mainnet/z_vendor/'+suffix).encode()
            data = data[:8]+struct.pack('<Q', len(path))+data[16:]
        equal(path, t.read('.rodata', target, len(path)))
    ref = t.read('.data.rel.ro', dest, len(data))
    equal(data, ref)
    reject(equal, flip(data, 8), ref)
    print('record', role, hex(dest), data.hex(), off, hex(target), path)


def helper(t, name, dest, role, kind):
    if role == 'resume':
        equal((name, kind), ('_Unwind_Resume', 4))
        code = t.read('.plt', dest, 6)
        equal(code[:2], b'\xff\x25')
        slot = dest+6+struct.unpack_from('<i', code, 2)[0]
        rel = t.elf.get_section_by_name('.rela.plt')
        r, = [r for r in rel.iter_relocations() if r['r_offset'] == slot]
        equal((r['r_info_type'], t.elf.get_section(rel['sh_link']).get_symbol(
            r['r_info_sym']).name), (7, name))
        print('PLT', hex(dest), hex(slot), name)
        return
    if kind == 9:
        va, tag = GOT[role] if role in GOT else (t.rel[dest], 'any_num')
        check(tag in name and t.rel[dest] == va, 'GOT')
        w = known(t, va)
        equal(w['bytes'], w['raw_equal_bytes'])
        print('GOT', hex(dest), hex(va), w['id'])
        dest = va
        if role in GOT:
            return
    child = t.functions[name]
    ref = t.code(dest)
    raw = child[1]
    if role in GAPS and not t.exchange:
        equal((len(raw), len(ref)), GAPS[role])
        w = known(t, dest)
        equal(w['component'], 'foundation')
        print('helper gap', role, hex(dest), len(raw), len(ref), w['id'], sha(raw), sha(ref))
        return
    equal(len(ref), len(raw))
    mask = set()
    for i, k, _, _ in child[2]:
        check(k in (2, 4, 9) and 0 <= i <= len(raw)-4, 'helper relocation')
        mask.update(range(i, i+4))
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    if t.exchange and role in ('error_drop', 'result_drop'):
        off, disp = (25, 8) if role == 'error_drop' else (37, 16)
        equal(set(diff)-mask, {off+1, off+2})
        equal(raw[off:off+4], bytes([0x48, 0x8b, 0x7f, disp]))
        equal(ref[off:off+4], bytes([0x48, 0x83, 0xc7, disp]))
        equal(ref[off+4], 0xe9)
        equal(dest+off+9+struct.unpack_from('<i', ref, off+5)[0], 0x3025e80)
        print('helper gap load vs address', role, hex(dest), off, disp, known(t, dest)['id'])
    else:
        check(set(diff) <= mask, f'helper {role} {dest:#x}')
    print('helper', role, hex(dest), len(raw), sha(raw), sha(ref), 'diff', diff,
          'relocations', [i for i, *_ in child[2]])


def place(t, obj, fn, a, column, bindings):
    name, raw, fields, idx, offset = fn
    equal((offset, obj.bytes(idx)), (0, raw))
    equal(len(raw), len(t.code(a)))
    print('function', hex(a), hex(a+len(raw)), name)
    unwind(t, obj, fn, a)
    out = bytearray(raw)
    for i, k, sym, ad in fields:
        symbol = key(obj, sym)
        if symbol not in bindings:
            role, values = t.labels[len(raw), i]
            dest = values[column]
            bindings[symbol] = role, dest
            for prefix, tag in [('state', 'TwapState'), ('waiting', 'WaitingTwap')]:
                if role.startswith(prefix):
                    check(tag in symbol, 'map role')
            if role in ('tables', 'key_tables'):
                tables(t, obj, fn, sym['st_shndx'], dest, a)
            elif k == 2 and role != 'display':
                datum(t, obj, sym, dest, role)
            else:
                helper(t, symbol, dest, role, k)
            print('bind', role, symbol)
        role, dest = bindings[symbol]
        check(k in (2, 4, 9) and out[i:i+4] == bytes(4), 'RELA field')
        if k == 4:
            equal(raw[i-1], 0xe8)
        if k == 9:
            check(role in GOT or role in ('any_num', 'key_num'), 'GOT role')
        check(ad == -4 or (role in ('tables', 'key_tables') and ad in (896, 968)), 'addend')
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, role, hex(dest))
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
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), len(raw)-len(diff)


def drop_links(t, bindings):
    # Outside both subjects. Resolve by symbol in the harness, then decode
    # the corresponding branch in the separately matched drop function.
    by_role = {role: (name, dest) for name, (role, dest) in bindings.items()}
    for parent, expected in [('state_drop', {'state_tree': 1, 'slice_drop': 3}),
                             ('waiting_drop', {'waiting_tree': 1}),
                             ('tracker_drop', {'state_tree': 1, 'waiting_tree': 1, 'slice_drop': 3})]:
        name, start = by_role[parent]
        fn = t.functions[name]
        code = t.code(start)
        for role, count in expected.items():
            symbol, dest = by_role[role]
            offsets = [off for off, k, sym, ad in fn[2] if k == 4 and ad == -4 and sym.name == symbol]
            equal(len(offsets), count)
            for i in offsets:
                check(code[i-1] in (0xe8, 0xe9), 'drop branch')
                equal(start+i+4+struct.unpack_from('<i', code, i)[0], dest)
            print('witness', parent, hex(start), role, hex(dest), offsets)


def register(changes):
    check(HERE == ROOT/REL, 'packet path')
    path = ITEMS/'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, PREFIX
    reg.PINNED += ('exchange.txt', 'bindings.txt', 'tracker.py', 'offline.log')
    reg.main()
    byte_windows_io.replace_windows(ROOT, changes)


def compare(t, base, rows, first, second, blob, changes, new, metrics):
    t.exchange = base == OTHER
    size, edge = (6828, 0xaa9) if t.exchange else (6832, 0xaa2)
    print(base.name)
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs'):
        print(path, sha((base/'harness'/path).read_bytes()))
    t.labels = {}
    for line in (HERE/('exchange.txt' if t.exchange else 'bindings.txt')).read_text().splitlines():
        name, extent, off, *values = line.split()
        equal(len(values), len(rows))
        t.labels[int(extent), int(off, 16)] = name, [int(s, 16) for s in values]
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((base/'census.json').read_bytes())['windows']}
    check(first.resolve() != second.resolve(), 'two independent builds')
    files = load(first, t.exchange)
    for f, g in zip(files, load(second, t.exchange), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'object pair')
    print('16 paired post-ThinLTO objects equal')
    objs = [census.Obj(f) for f in files]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    for column, row in enumerate(rows):
        a, *_, market = row
        ((obj, fn),) = [(o, f) for o in objs for f in o.funcs if len(f[1]) == size
                   and market+'Market' in f[0] and 'TwapTracker' in f[0]]
        seq = t.functions[key(obj, next(s for i, _, s, _ in fn[2] if i == edge))]
        check('visit_seq' in seq[0] and market+'Market' in seq[0] and 'TwapTracker' in seq[0], 'sequence')
        equal((len(fn[2]), len(seq[1]), len(seq[2])), (94, 829, 24) if t.exchange else (94, 971, 27))
        equal(sha(fn[1]), old[a]['body_sha256'])
        equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
        b = t.labels[size, edge][1][column]
        bindings = {}
        for va, f in [(a, fn), (b, seq)]:
            out, matches = place(t, obj, f, va, column, bindings)
            if t.exchange and va == b:
                print('sequence confirmation only', hex(va), matches, len(out), known(t, va)['id'])
                continue
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
            w = dict(component='orderbook', target='node115', start=va, end=va+len(out),
                     target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                     evidence=REL+'/windows.json', relocations=None,
                     boundary_basis='Complete #115 TwapTracker FDE, CFI, LSDA and rustc 1.95.0 '
                                    'post-ThinLTO STT_FUNC with target-assisted ELF placement')
            if va == a:
                prior = shard[a].get('prior_candidate', shard[a])
                equal(prior['evidence'], str(base.relative_to(ROOT))+'/census.json')
                equal(prior['source']['body_sha256'], sha(fn[1]))
                equal(prior['target_body_sha256'], sha(out))
                w.update(id=prior['id'], label=prior['label'], prior_candidate=prior)
                check(shard[a] in (prior, w), 'prior candidate')
                changes[w['id']] = w
            else:
                w.update(id=PREFIX+f'{va:x}', label=f'{market} TwapTracker byte sequence visitor ({va:#x})')
                new.append(w)
            metrics.append(dict(start=va, raw_sha256=sha(f[1]), raw_equal=matches,
                                placed_equal=len(out), fields=len(f[2]), market=market))
            blob.extend(out)
        if t.exchange:
            equal(len(bindings), len(t.labels))
            continue
        drop_links(t, bindings)
        wrong = {name: (role, t.labels[6832, 0x96c][1][column] if role == 'state_tree' else dest)
                 for name, (role, dest) in bindings.items()}
        reject(drop_links, t, wrong)
        if column in (0, 2):
            role_map = {role: (symbol, dest) for symbol, (role, dest) in bindings.items()}
            name, start = role_map['next_key']
            reader = t.functions[name]
            equal((len(reader[1]), len(reader[2])), (2054, 33))
            print('confirmation only, shared MapAccess::next_key')
            placed, n = place(t, obj, reader, start, column, bindings)
            print('next_key raw, placed', n, len(placed))
            by_role = dict(bindings.values())
            for k, field in [('state', b'user_to_id_to_state'), ('wait', b'user_to_id_to_waiting')]:
                for suffix, want in [('first', field[:16]), ('last', field[-16:])]:
                    va = by_role['key_'+k+'_'+suffix]
                    equal(t.read('.rodata', va, 16), want)
            equal(len(bindings), len(t.labels))
        else:
            equal(len(bindings), len(t.labels)-10)
        equal(len({d for _, d in bindings.values()}), len(bindings))


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs', 'l/src/trackers.rs'):
        print(path, sha((BASE/'harness'/path).read_bytes()))
    t = Target()
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        s = t.elf.get_section_by_name(section)
        t.sections[section] = s['sh_addr'], s.data()
    t.rel = {a: d for a, i, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if i == 8}
    for row in ROWS+EXCHANGE:
        callers(t, row)
    blob, changes, new, metrics = bytearray(), {}, [], []
    compare(t, BASE, ROWS, args.first, args.second, blob, changes, new, metrics)
    compare(t, OTHER, EXCHANGE, args.third, args.fourth, blob, changes, new, metrics)
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=new,
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.generate:
            (HERE/name).write_bytes(data)
        equal((HERE/name).read_bytes(), data)
    for group in (metrics[:8:2], metrics[1:8:2], metrics[8:]):
        print('FDEs', len(group), 'raw, placed, fields',
              [sum(w[k] for w in group) for k in ('raw_equal', 'placed_equal', 'fields')])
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
