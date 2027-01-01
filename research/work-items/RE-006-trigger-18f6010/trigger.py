"""Node #115 TriggerOrder and PerpData placement and market checks."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-trigger-18f6010'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, datum, edge,
                     equal, flip, instructions, key, known, load, reject, sha, unwind, word,
                     capstone, elftools, plain_frame, market_paths)

ROWS = {
    5344: ('TriggerOrder', 74, [0x18f6010, 0x1915d20, 0x30480b0, 0x32e8ad0, 0x49d8030, 0x4b70950]),
    777: ('TriggerOrder', 18, [0x1839a00, 0x1839d10, 0x2fbfa10, 0x2fbfd20, 0x4811d20, 0x4812030]),
    5514: ('PerpData', 92, [0x18e0910, 0x306b120, 0x48a23b0]),
    756: ('PerpData', 12, [0x2fd6340, 0x4826f50]),
}
SIZES = {0x184f600: (756, 979)}
DROPS = {0x30273d0: 26, 0x300da10: 33}


def identify(t):
    labels = market_paths(t)
    markets = {}
    for a in ROWS[5344][2]:
        ops = instructions(t, a)
        equal(ops[0x277][0], 'call')
        core = int(ops[0x277][1], 16)
        equal(known(t, core)['raw_equal_bytes'], 8783)
        role = labels[core]
        seq = int(ops[0x93b][1], 16)
        check(seq in ROWS[777][2], 'sequence')
        slot = a+0xbc+struct.unpack_from('<i', t.code(a), 0xb8)[0]
        equal(slot, 0x64e2af8 if role == 'Spot' else 0x64e2c20)
        markets[a] = markets[seq] = role
        print('market', role, hex(a), hex(core), hex(seq), hex(slot))
    equal(len(markets), 12)
    for a in ROWS[5514][2]:
        dest = int(instructions(t, a)[0x12a5][1], 16)
        check(dest in ROWS[756][2] or dest == 0x184f600, 'PerpData sequence')
        print('PerpData', hex(a), hex(dest), known(t, dest)['component'])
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
    if i in (0x97, 0x8a) and len(fn[1]) >= 4905:
        size = {5344: 972, 5514: 1896}[len(fn[1])]
        equal(data, bytes(size))
        equal(len(obj.relocs[ix]), size//4)
        boundaries = set(instructions(t, a))
        ranges = [(0, 900), (900, 972)]
        if size == 1896:
            ranges.extend([(972, 1872), (1872, size)])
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
        elif len(data) == 24 and i not in (0x55, 0xc3f):
            line = word(data, 16)
            check(line in (569, 574, 588, 593, 621, 1096), 'Location')
            role = 'loc'+str(line)
        else:
            equal(len(data), 24 if i in (0x55, 0xc3f) else 16)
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
    if n in (756,):
        plain_frame(t, obj, fn, a)
    else:
        unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        check(ad == -4 or (k == 2 and ad in (896, 968, 1868)), 'addend')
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
    for p in ('README.md', 'layout.txt', 'trigger.py', 'incoming.txt', 'offline.log', 'windows.json', 'bodies.bin'):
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
            requested = old[a]['symbol'].replace('PerpMarket', markets.get(a, 'Perp')+'Market')
            (obj, fn), = [(o, f) for o in objs for f in o.funcs if len(f[1]) == n and
                          census.demangle([f[0]])[0] == requested]
            equal(representative[1], fn[1])
            equal([(i, k, ad) for i, k, _, ad in representative[2]],
                  [(i, k, ad) for i, k, _, ad in fn[2]])
            print('candidate', hex(a), requested)
            selected[a] = obj, fn
            t.raw[a] = fn[1]
    equal(len(set(t.raw.values())), 4)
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
    equal(len(t.links), 8)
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
