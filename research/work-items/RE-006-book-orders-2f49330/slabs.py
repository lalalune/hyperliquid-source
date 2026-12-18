"""Node #115 BookOrders and Slab placement and market checks."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-book-orders-2f49330'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, datum, edge,
                     equal, flip, instructions, key, known, load, reject, sha, unwind, word,
                     capstone, elftools)

ROWS = {
    6891: ('BookOrders', 107, [0x2f49330, 0x2f74830, 0x47ad9e0, 0x47bdd50]),
    699: ('Slab', 18, [0x18270a0, 0x1827360, 0x2fab980, 0x2fabc40, 0x47fee50, 0x47ff110]),
}
DROPS = {0x30273d0: 26, 0x3014cc0: 53}


def identify(t):
    labels = {}
    for line in (ITEMS/'RE-006-open-orders-1a90990/paths.txt').read_text().splitlines():
        role, *chain = line.split()
        if len(chain) != 10:
            continue
        caller, site, parent = [int(x, 0) for x in chain[4:7]]
        if parent not in (0x1adb670, 0x1b68ce0, 0x31f1170, 0x325b610, 0x49c4280, 0x4ad3210):
            continue
        equal(instructions(t, caller)[site-caller], ('call', hex(parent)))
        equal(labels.setdefault(parent, role), role)
    equal(len(labels), 6)
    markets = {}
    for parent, role in sorted(labels.items()):
        short = parent in (0x1adb670, 0x1b68ce0)
        ops = instructions(t, parent)
        calls = (0x503, 0x1a30) if short else (0x500, 0x1a25)
        equal(ops[calls[0]], ops[calls[1]])
        equal(ops[calls[0]][0], 'call')
        a = int(ops[calls[0]][1], 16)
        for mov, lea in ([(0x4ef, 0x4fc), (0x1a28, 0x1a19)] if short else
                         [(0x4ec, 0x4f9), (0x1a1d, 0x1a0e)]):
            equal(ops[mov], ('mov', 'ecx, 0xa'))
            equal(t.code(parent)[lea:lea+3], b'\x48\x8d\x15')
            ptr = parent+lea+7+struct.unpack_from('<i', t.code(parent), lea+3)[0]
            equal(t.read('.rodata', ptr, 10), b'BookOrders')
            print('name', hex(parent+lea), hex(ptr), role)
        code = t.code(a)
        ops = instructions(t, a)
        equal(ops[0x17], ('cmp', 'rcx, 0xa'))
        equal(code[31:39]+code[49:51], b'_ExtStruct')
        equal(ops[0x2c8], ops[0x4ca])
        equal(ops[0x2c8][0], 'call')
        entry = int(ops[0x2c8][1], 16)
        seq = int(ops[0x79d if short else 0x77e][1], 16)
        check(seq in ROWS[699][2], 'Slab byte visitor')
        visitor = instructions(t, seq)
        equal(visitor[0x226], ('add', 'r13, 0x110'))
        equal(visitor[0x273], ('imul', 'rsi, r15, 0x110'))
        markets[seq] = role
        print('market', role, hex(parent), hex(a), len(code), hex(entry), hex(seq), code[:60].hex())
        if short:
            equal(len(code), 6776)
            equal(ops[0x55e], ('call', '0x23267e0'))
            equal(ops[0x5e4], ops[0x55e])
            reject(equal, len(code), 6891)
            print('unmatched wrapper', hex(a), sha(code))
        else:
            equal(known(t, parent)['raw_equal_bytes'], 13934)
            check(a in ROWS[6891][2], 'wrapper')
            slot = a+0x168+struct.unpack_from('<i', code, 0x164)[0]
            equal(slot, 0x64e26a8 if role == 'Spot' else 0x64e2728)
            markets[a] = role
    equal(len(markets), 10)
    return markets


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


def data_ref(t, obj, fn, a, i, s, dest):
    if s['st_shndx'] == 'SHN_UNDEF':
        obj, s = t.extern[s.name]
    ix = s['st_shndx']
    data = obj.bytes(ix)
    if i == 0x13f and len(fn[1]) == 6891:
        size = 1064
        equal(data, bytes(size))
        equal(len(obj.relocs[ix]), size//4)
        boundaries = set(instructions(t, a))
        ranges = [(0, 900), (900, 972), (972, 992), (992, size)]
        for lo, hi in ranges:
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
        elif len(data) == 24 and i != 0xf1:
            line = word(data, 16)
            check(line in (569, 574, 588, 593, 621, 1096), 'Location')
            role = 'loc'+str(line)
        else:
            equal(len(data), 24 if i == 0xf1 else 16)
    datum(t, obj, s, dest, role)


def callee(t, name, dest, kind):
    if dest in DROPS:
        _, raw, fields, _, _ = t.functions[name]
        ref = t.code(dest)
        print('gap', hex(dest), len(raw), len(ref), sha(raw), sha(ref))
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
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        check(ad == -4 or (k == 2 and ad in (896, 968, 988)), 'addend')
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
    for p in ('README.md', 'layout.txt', 'slabs.py', 'incoming.txt', 'offline.log', 'windows.json', 'bodies.bin'):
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
            check('::book::'+record in old[a]['symbol'], 'record')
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
    equal(len(set(t.raw.values())), 2)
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
    equal(len(t.links), 4)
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
