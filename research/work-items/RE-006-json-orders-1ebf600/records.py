"""Node #115 JSON order record placement and market checks."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-json-orders-1ebf600'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, datum, edge,
                     equal, flip, instructions, key, known, load, reject, sha, unwind, word,
                     capstone, elftools)

ROWS = {
    8454: ('BookOrder', 169, [0x1ebf600, 0x1f85720]),
    3277: ('WaitingTwap', 67, [0x1edd2f0, 0x1f1e190]),
    3869: ('TrailingStopOrder', 101, [0x1ec79d0, 0x1ed9550]),
    3553: ('TwapSchedule', 87, [0x1ebc510, 0x1f1c060]),
    3132: ('TriggerOrder', 83, [0x1f07e50, 0x1f76370]),
    2657: ('PerpData', 68, [0x1f93130]),
    4210: ('Slab', 97, [0x4003100, 0x409f820]),
    3629: ('TwapSchedule', 88, [0x3ff6f50, 0x4077030]),
    2738: ('PerpData', 69, [0x4124330]),
    8548: ('BookOrder', 169, [0x4025960, 0x409a820]),
    3204: ('TriggerOrder', 83, [0x408fc50, 0x40f9950]),
    3347: ('WaitingTwap', 68, [0x40676f0, 0x409e0a0]),
    3923: ('TrailingStopOrder', 101, [0x4086e20, 0x40bf270]),
}
SIZES = {
    0x1d75420: (207, 102),
    0x1eb2650: (7592, 7590),
    0x1f268b0: (7592, 7590),
    0x269c7a0: (1589, 1598),
    0x269d730: (1705, 1544),
    0x269de40: (1705, 1544),
    0x269e4d0: (1630, 1542),
    0x2787b70: (171, 169),
    0x2d37a80: (622, 626),
    0x2d37d00: (622, 626),
    0x2e322d0: (110, 123),
    0x38cb5e0: (622, 626),
    0x38cb860: (622, 626),
    0x3ef1a90: (207, 102),
    0x3f0f350: (1589, 1638),
    0x3fe29b0: (7682, 7680),
    0x4068410: (7682, 7680),
    0x4216900: (1705, 1729),
    0x4217050: (1705, 1729),
    0x4217720: (1630, 1727),
    0x46f3240: (110, 123),
    0x46f3e00: (171, 169),
}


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


def identify(t):
    markets = {}

    def call(a, i):
        op, arg = instructions(t, a)[i]
        equal(op, 'call')
        return int(arg, 0)

    for perp, schedule, waiting, book, stop, trigger, sz, px, nested in [
            (2657, 3553, 3277, 8454, 3869, 3132, 0x748, 0x7b6, 0x34b),
            (2738, 3629, 3347, 8548, 3923, 3204, 0x758, 0x7c6, 0x359)]:
        price = call(ROWS[perp][2][0], 0x606)
        for a in ROWS[schedule][2]:
            helper = call(a, px)
            inner = call(helper, 0xc6)
            role = 'Perp' if inner == price else 'Spot'
            def unique(n, i, target):
                hit, = [p for p in ROWS[n][2] if call(p, i) == target]
                return hit
            wait = unique(waiting, nested, a)
            order = unique(book, 0x8da, call(a, sz))
            core = call(order, 0x879)
            trailing = unique(stop, 0x3b6, core)
            equal(call(trailing, 0x404), helper)
            trig = unique(trigger, 0x2c7, core)
            for addr in (a, wait, order, trailing, trig):
                check(addr not in markets, 'duplicate market')
                markets[addr] = role
            print('market', role, 'PerpData price', hex(price), 'inner', hex(inner),
                  'schedule, wait, order, core, trailing, trigger',
                  *map(hex, (a, wait, order, core, trailing, trig)))
        equal({markets[a] for a in ROWS[schedule][2]}, {'Spot', 'Perp'})
    for slab in ROWS[4210][2]:
        vec = call(slab, 0x479)
        visit = call(vec, 0xb8)
        entry = call(visit, 0xa3)
        order, = [a for a in ROWS[8548][2] if any(p == entry for p, _ in t.incoming[a])]
        markets[slab] = markets[order]
        print('slab', markets[order], *map(hex, (slab, vec, visit, entry, order)))
    return markets


def data_ref(t, obj, fn, a, i, s, dest):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    rel = obj.relocs[ix]
    if not rel or len(data) == 16:
        return datum(t, obj, s, dest, hex(i))
    if len(rel) > 1:
        equal(len(data), 4*len(rel))
        equal(data, bytes(len(data)))
        out = bytearray()
        bounds = set(instructions(t, a))
        for j in range(0, len(data), 4):
            k, label, ad = rel[j]
            equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
            check(ad-j in bounds, 'case boundary')
            out.extend(struct.pack('<i', a+ad-j-dest))
        ref = t.read('.rodata', dest, len(out))
        equal(out, ref)
        for j in range(0, len(out), 4):
            reject(equal, flip(out, j), ref)
        print('dispatch', hex(dest), len(rel), out.hex())
        return
    if len(data) == 24:
        k, ptr, add = rel[0]
        equal(k, 1)
        pos = ptr['st_value']+add
        path = obj.bytes(ptr['st_shndx'])[pos:pos+word(data, 8)]
        tail = {570: 'read.rs', 1849: 'de.rs', 1838: 'de.rs'}[word(data, 16)]
        check(path.endswith(('serde_json-1.0.152/src/'+tail).encode()), 'path')
        path = ('/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/'+tail).encode()
        equal(t.read('.rodata', t.rel[dest], len(path)), path)
        data = data[:8]+struct.pack('<Q', len(path))+data[16:]
        equal(data, t.read('.data.rel.ro', dest, 24))
        print('location', hex(dest), path, data.hex())
        return
    equal(len(data), 32)
    if word(data, 16) == 8:
        return datum(t, obj, s, dest, 'vtable')
    equal(data, struct.pack('<QQQQ', 0, 0, 1, 0))
    equal(data, t.read('.data.rel.ro', dest, 32))
    kind, method, ad = rel[24]
    equal((kind, ad), (1, 0))
    name = key(obj, method)
    check('Expected3fmt' in name, 'Expected')
    target = t.rel[dest+24]
    _, raw, fields, _, _ = t.functions[name]
    (off, k, lit, add), = fields
    equal((len(raw), off, k, add), (25, 14, 2, -4))
    ref = t.code(target)
    addr = target+off-add+struct.unpack_from('<i', ref, off)[0]
    datum(t, t.owners[name], lit, addr, 'expected')
    out = bytearray(raw)
    struct.pack_into('<i', out, off, addr+add-target-off)
    equal(out, ref)
    reject(equal, flip(out, off), ref)
    print('Expected', hex(dest), hex(target), hex(addr), name, raw.hex(), out.hex())


def callee(t, name, dest, kind):
    if dest == 0x64e08f8:
        equal((kind, t.rel[dest]), (9, 0x5c56b60))
        check(name.endswith('9parse_str'), 'parse_str')
        equal(known(t, t.rel[dest])['raw_equal_bytes'], 619)
        print('GOT parse_str', hex(dest), hex(t.rel[dest]))
    elif dest in SIZES:
        _, raw, fields, _, _ = t.functions[name]
        ref = t.code(dest)
        equal((len(raw), len(ref)), SIZES[dest])
        print('extent gap', hex(dest), len(raw), len(ref), sha(raw), sha(ref))
    else:
        edge(t, name, dest, kind)


def compare(t, a, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    n = len(raw)
    equal((offset, len(ref), len(fields)), (0, n, ROWS[n][1]))
    equal(obj.bytes(idx), raw)
    print('FDE', hex(a), hex(a+n), name)
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        check(ad == -4, 'addend')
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
    for p in ('README.md', 'layout.txt', 'records.py', 'incoming.txt', 'offline.log', 'windows.json', 'bodies.bin'):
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
    markets = identify(t)
    for first, second in [(args.first, args.second), (args.upper_a, args.upper_b)]:
        one = load(first)
        for f, g in zip(one, load(second), strict=True):
            check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('32 paired post-ThinLTO CGUs equal')
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []
    selected = {}
    t.raw = {}
    for first, upper in [(args.first, False), (args.upper_a, True)]:
        objs = [census.Obj(f) for f in load(first)]
        t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
        t.owners = {fn[0]: o for o in objs for fn in o.funcs}
        t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                    if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
        current = {}
        for n, (record, _, group) in ROWS.items():
            if (group[0] >= 0x3000000) != upper:
                continue
            for a in group:
                obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                               sha(f[1]) == old[a]['body_sha256'] and
                               census.demangle([f[0]])[0] == old[a]['symbol'])
                check('::book::'+record in old[a]['symbol'], 'record')
                equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
                representative = fn
                requested = old[a]['symbol'].replace('PerpMarket', markets.get(a, 'Perp')+'Market')
                (obj, fn), = [(o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                              census.demangle([f[0]])[0] == requested]
                equal(representative[1], fn[1])
                equal([(i, k, ad) for i, k, _, ad in representative[2]],
                      [(i, k, ad) for i, k, _, ad in fn[2]])
                print('candidate', hex(a), requested)
                current[a] = obj, fn
                selected[a] = n
                t.raw[a] = fn[1]
        for a, (obj, fn) in current.items():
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
    equal(len(set(t.raw.values())), 13)
    equal(t.links, {(p, i, a) for a, refs in t.incoming.items() for p, i in refs if p in selected})
    equal(len(t.links), 8)
    for p, i, a in sorted(t.links):
        print('internal', hex(p), hex(i), hex(a))
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=[],
                  replacements=list(changes.values()), comparisons=metrics)
    for name, data in [('windows.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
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
    parser.add_argument('upper_a', type=Path)
    parser.add_argument('upper_b', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
