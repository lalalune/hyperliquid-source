"""Place the ten compiled orderbook readers and check their interconnections."""
import argparse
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
REL = 'research/work-items/RE-006-order-readers-19c5200'
sys.path.insert(0, str(ITEMS/'RE-006-book-readers-31f1170'))
from book import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, datum, edge,
                  equal, flip, instructions, key, known, load, reject, sha, unwind, word)

# Length -> name, number of RELA fields, address columns in layout.txt.
ROWS = {
    1959: ('OrderCore', 23, [0x1832b30, 0x18332e0, 0x2fb8dd0, 0x2fb9580, 0x480ad60, 0x480b510]),
    1649: ('BookOrder', 28, [0x1831e30, 0x18324b0, 0x2fb80d0, 0x2fb8750, 0x480a060, 0x480a6e0]),
    776: ('WaitingTwap', 14, [0x18471a0, 0x18474b0, 0x2fcdb50, 0x2fcde60, 0x481f370, 0x481f680]),
    4905: ('TwapSchedule', 94, [0x1a255a0, 0x1abb2f0, 0x32c8460, 0x3397bc0, 0x48f8db0, 0x4a0da80]),
    1065: ('TwapSchedule', 21, [0x184a3e0, 0x184a810, 0x2fd0c10, 0x2fd1040, 0x4821da0]),
    8783: ('OrderCore', 130, [0x19c5200, 0x1abd6f0, 0x32642d0, 0x32c1970, 0x4a73e70, 0x4b4e780]),
    8731: ('BookOrder', 141, [0x1b63470, 0x1c1ae90, 0x3190d40, 0x3226a70, 0x492fdf0, 0x4c12390]),
    6091: ('TrailingStopOrder', 94, [0x19879b0, 0x1bdfae0, 0x304a010, 0x30c99e0, 0x4b8b2c0, 0x4bbc9a0]),
    915: ('TrailingStopOrder', 20, [0x184e7e0, 0x184eb80, 0x2fd54b0, 0x2fd5850, 0x4826130, 0x48264d0]),
    6442: ('WaitingTwap', 77, [0x18cd4f0, 0x1c2f940, 0x32b51b0, 0x33bcfd0, 0x4925b20, 0x4bbe170]),
}
SIZES = {0x2787a20: (328, 326), 0x46f3cb0: (328, 326), 0x5656770: (328, 326),
         0x2787c20: (251, 249), 0x46f3bb0: (251, 249), 0x56568c0: (251, 249),
         0x4821900: (1065, 1172),
         0x1a03ff0: (2083, 2078), 0x32e36c0: (2083, 2078), 0x4981a70: (2083, 2078),
         0x2f3dd80: (404, 432), 0x2f390a0: (404, 432), 0x2f3b750: (404, 432),
         0x2f359f0: (509, 549), 0x2f36f30: (541, 585)}
DROPS = {0x30273d0: 26, 0x3011310: 33, 0x300c6b0: 33, 0x300c620: 33}


def crossrefs(t):
    refs = {}
    for line in (HERE/'incoming.txt').read_text().splitlines():
        parent, site, dest = [int(x, 0) for x in line.split()]
        equal(instructions(t, parent)[site-parent], ('call', hex(dest)))
        refs.setdefault(dest, []).append((parent, site))
    equal(set(refs), {a for _, _, group in ROWS.values() for a in group})
    for a, hits in sorted(refs.items()):
        print('incoming', hex(a), [(hex(p), hex(i)) for p, i in hits])
    return refs


def market_paths(t):
    # Use the earlier TwapTracker paths for the market labels. Recover the
    # pairing of the other four readers by price callee and direct calls.
    paths = ITEMS/'RE-006-open-orders-1a90990/paths.txt'
    witnesses = {}
    for line in paths.read_text().splitlines():
        role, *chain = line.split()
        waiting, trigger = [int(v, 0) for v in chain[-2:]]
        if waiting not in ROWS[6442][2]:
            continue
        equal(witnesses.setdefault(waiting, (role, trigger)), (role, trigger))
    equal(set(witnesses), set(ROWS[6442][2]))
    groups = {}
    def call(a, i):
        op, arg = instructions(t, a)[i]
        equal(op, 'call')
        return int(arg, 0)
    def slot(a, pos):
        raw = t.code(a)
        equal(raw[pos-2:pos], b'\xff\x15')
        return a+pos+4+struct.unpack_from('<i', raw, pos)[0]
    for waiting, (role, trigger) in sorted(witnesses.items()):
        for i in (0x4a7, 0x1065):
            equal(call(waiting, i), trigger)
        equal(known(t, trigger)['raw_equal_bytes'], 2890)
        price = call(trigger, 0x614)
        def unique(n, i, target):
            hit, = [a for a in ROWS[n][2] if call(a, i) == target]
            return hit
        core = unique(8783, 0x53a, price)
        stop = unique(6091, 0x377, price)
        equal(call(stop, 0x43d), core)
        equal(call(stop, 0xedf), core)
        order = unique(8731, 0x5d1, core)
        seq = call(stop, 0xe4b)
        check(seq in ROWS[915][2], 'sequence')
        slots = [slot(trigger, 0xab), slot(waiting, 0xac), slot(core, 0xb8),
                 slot(stop, 0xb8), slot(order, 0xb8)]
        choices = {'Spot': [0x64e28f0, 0x64e4b40, 0x64e3d40, 0x64e48a0, 0x64e4360],
                   'Perp': [0x64e41b8, 0x64e2960, 0x64e3300, 0x64e30b0, 0x64e4aa0]}
        equal(slots, choices[role])
        reject(equal, slots, choices['Spot' if role == 'Perp' else 'Perp'])
        rel = call(core, 0x332)
        equal(call(core, 0x1525), rel)
        equal(known(t, rel)['raw_equal_bytes'], 5730)
        schedule = call(waiting, 0x4ea)
        equal(call(waiting, 0x10a7), schedule)
        equal(slot(schedule, 0xa8), 0x64e36e8 if role == 'Spot' else 0x64e3d28)
        children = [call(core, 0xb60), call(order, 0xef6), call(waiting, 0x69a), schedule]
        for n, addr in zip((1959, 1649, 776, 4905), children, strict=True):
            check(addr in ROWS[n][2], 'child')
        child = call(schedule, 0x92a)
        if schedule == 0x4a0da80:
            equal(child, 0x4821900)
        else:
            check(child in ROWS[1065][2], 'schedule sequence')
            children.append(child)
        print('children', role, hex(waiting), *map(hex, children))
        for a in (waiting, core, stop, order, seq, *children):
            check(a not in groups, 'duplicate copy')
            groups[a] = role
        print('group', role, *map(hex, (waiting, trigger, price, core, stop, order, seq, rel)), 'slots', *map(hex, slots))
    return groups


def plain_frame(t, obj, fn, a):
    from verify import unwind as plain
    eh, = [i for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame']
    data = obj.bytes(eh)
    pc, = [o for o, (k, s, ad) in obj.relocs[eh].items()
           if (k, s['st_shndx'], ad) == (2, fn[3], 0)]
    cie = pc-4-word(data, pc-4)
    def record(off):
        return data[off:off+4+word(data, off)]
    frame = record(pc-8)
    equal(word(frame, 12), len(fn[1]))
    equal([o for o in obj.relocs[eh] if pc-8 <= o < pc-8+len(frame)], [pc])
    equal(plain(t, a, record(cie), frame), word(t.read('.eh_frame', t.frames[a]['fde'], 4))+4)
    print('CIE', hex(t.frames[a]['cie']), record(cie).hex(), 'no LSDA')


def data_ref(t, obj, fn, a, i, s, dest):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    if i in (0x97, 0x8c, 0x89) and len(fn[1]) >= 4905:
        size = {8783: 1016, 8731: 1020, 6091: 996, 6442: 996, 4905: 1008}[len(fn[1])]
        equal(data, bytes(size))
        equal(len(obj.relocs[ix]), size//4)
        boundaries = set(instructions(t, a))
        for lo, hi in [(0, 900), (900, 972), (972, size)]:
            out = bytearray()
            for j in range(lo, hi, 4):
                k, label, add = obj.relocs[ix][j]
                equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
                check(lo+add-j in boundaries, 'case boundary')
                out.extend(struct.pack('<i', a+add-j-dest))
            ref = t.read('.rodata', dest+lo, len(out))
            equal(out, ref)
            for j in range(0, len(out), 4):
                reject(equal, flip(out, j), ref)
            print('dispatch', hex(dest+lo), len(out)//4, sha(out))
        return
    role = hex(i)
    if obj.relocs[ix]:
        if len(data) == 32:
            role = 'vtable'
        elif len(data) == 24 and i not in (0x55, 0x38e, 0x33c):
            line = word(data, 16)
            check(line in (569, 574, 588, 593, 621, 1096), 'Location')
            role = 'loc'+str(line)
        else:
            equal(len(data), 24 if i in (0x55, 0x38e, 0x33c) else 16)
    datum(t, obj, s, dest, role)


def callee(t, name, dest, kind):
    if dest in SIZES or dest in DROPS:
        _, raw, fields, _, _ = t.functions[name]
        ref = t.code(dest)
        print('gap', hex(dest), len(raw), len(ref), sha(raw), sha(ref))
        if dest in SIZES:
            equal((len(raw), len(ref)), SIZES[dest])
            return
        equal(len(raw), len(ref))
        mask = {j for i, _, _, _ in fields for j in range(i, i+4)}
        diff = {i for i, (x, y) in enumerate(zip(raw, ref)) if x != y}
        i = DROPS[dest]
        equal(diff-mask, {i, i+1})
        equal((raw[i:i+2], ref[i:i+2]), (b'\x8b\x7f', b'\x83\xc7'))
        print('drop', raw[i-1:i+3].hex(), ref[i-1:i+3].hex(), sorted(diff), sorted(mask))
        return
    edge(t, name, dest, kind)


def compare(t, a, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    n = len(raw)
    equal((offset, len(ref), len(fields)), (0, n, ROWS[n][1]))
    equal(obj.bytes(idx), raw)
    print('FDE', hex(a), hex(a+n), name)
    if n in (776, 1065):
        plain_frame(t, obj, fn, a)
    else:
        unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        check(ad == -4 or (k == 2 and ad in (896, 968)), 'addend')
        mask.update(range(i, i+4))
        if symbol not in bindings:
            dest = t.labels[n, i][col]
            bindings[symbol] = dest
            print('bind', hex(i), hex(dest), symbol)
            if k == 2 and symbol not in t.functions:
                data_ref(t, obj, fn, a, i, s, dest)
            else:
                callee(t, symbol, dest, k)
        dest = bindings[symbol]
        if dest in t.incoming:
            check((a, a+i-1) in t.incoming[dest], 'cross-reader call')
            equal(t.functions[symbol][1], t.raw[dest])
            t.links.add((a, a+i-1, dest))
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(size == n for size, _ in t.labels))
    equal(len(mask), 4*len(fields))
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\x00', ref)
    for i in range(len(out)):
        reject(equal, flip(bytes(out), i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', bad, i)[0]+8)
        reject(equal, bad, ref)
    diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
    check(set(diff) <= mask, 'non-RELA')
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), len(raw)-len(diff)


def register(changes):
    check(HERE == ROOT/REL, 'packet')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    for p in ('README.md', 'layout.txt', 'readers.py', 'incoming.txt', 'offline.log', 'windows.json', 'bodies.bin'):
        pins[REL+'/'+p] = sha((HERE/p).read_bytes())
    byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs'):
        print(path, sha((BASE/'state'/path).read_bytes()))

    t = Target()
    t.exchange = True
    for section in ('.data.rel.ro', '.gcc_except_table', '.plt'):
        sec = t.elf.get_section_by_name(section)
        t.sections[section] = sec['sh_addr'], sec.data()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    t.coverage = {w['start']: w for w in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
    t.labels = {}
    for line in (HERE/'layout.txt').read_text().splitlines():
        size, off, *values = [int(x, 0) for x in line.split()]
        equal(len(values), len(ROWS[size][2]))
        t.labels[size, off] = values
    t.incoming = crossrefs(t)
    t.links = set()
    markets = market_paths(t)
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []

    selected = {}
    t.raw = {}
    for n, (record, _, group) in ROWS.items():
        for a in group:
            obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                           sha(f[1]) == old[a]['body_sha256'] and
                           census.demangle([f[0]])[0] == old[a]['symbol'])
            check('::book::'+record+'<' in old[a]['symbol'], 'record')
            equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
            representative = fn
            requested = old[a]['symbol'].replace('PerpMarket', markets[a]+'Market')
            (obj, fn), = [(o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                          census.demangle([f[0]])[0] == requested]
            equal(representative[1], fn[1])
            equal([(i, k, ad) for i, k, _, ad in representative[2]],
                  [(i, k, ad) for i, k, _, ad in fn[2]])
            print('candidate', hex(a), requested)
            selected[a] = obj, fn
            t.raw[a] = fn[1]
    equal(len(set(t.raw.values())), 10)
    for a, (obj, fn) in selected.items():
        n = len(fn[1])
        col = ROWS[n][2].index(a)
        out, count = compare(t, a, obj, fn, col)
        prior = shard[a].get('prior_candidate', shard[a])
        equal(prior['evidence'], str(BASE.relative_to(ROOT))+'/census.json')
        equal(prior['source']['body_sha256'], sha(fn[1]))
        equal(prior['target_body_sha256'], sha(out))
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
        w = dict(component='orderbook', target='node115', start=a, end=a+n,
                 id=prior['id'], label=prior['label'], prior_candidate=prior,
                 target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                 evidence=REL+'/windows.json', relocations=None,
                 boundary_basis='Complete #115 orderbook reader FDE, CFI, LSDA and rustc 1.95.0 post-ThinLTO '
                                'STT_FUNC with target-assisted ELF placement')
        check(shard[a] in (prior, w), 'prior candidate')
        changes[w['id']] = w
        metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                            placed_equal=n, fields=len(fn[2])))
        blob.extend(out)
    equal(t.links, {(p, i, a) for a, refs in t.incoming.items() for p, i in refs if p in selected})
    equal(len(t.links), 59)
    for p, i, a in sorted(t.links):
        print('internal', hex(p), hex(i), hex(a))
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[],
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.generate:
            (HERE/name).write_bytes(data)
        equal((HERE/name).read_bytes(), data)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    if args.register:
        register(changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
