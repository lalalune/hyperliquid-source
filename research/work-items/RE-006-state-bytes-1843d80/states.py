"""TwapState byte visitors and their six MessagePack parents."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-state-bytes-1843d80'
sys.path.insert(0, str(ITEMS/'RE-006-order-readers-19c5200'))
from readers import (BASE, SHA, SHARD, Target, byte_windows_io, capstone, census, check,
                     data_ref, edge, elftools, equal, flip, instructions, key, known, load,
                     market_paths, plain_frame, reject, sha)

ROWS = {1184: ('TwapState', 23, [0x1843d80, 0x1844220, 0x2fca7c0, 0x2fcac60, 0x481bd00, 0x481c1a0])}
PARENTS = [0x196e3a0, 0x1991010, 0x3382be0, 0x30a0690, 0x4a356d0, 0x4b4cc00]


def parents(t, objs):
    roles = market_paths(t)
    markets = {}
    for a, p in zip(ROWS[1184][2], PARENTS, strict=True):
        ops = instructions(t, p)
        equal(ops[0x6cd], ('call', hex(a)))
        equal(ops[0x4d7], ops[0x11d3])
        equal(ops[0x4d7][0], 'call')
        schedule = int(ops[0x4d7][1], 16)
        equal(known(t, schedule)['raw_equal_bytes'], 4905)
        role = markets[a] = roles[schedule]
        # Check the separate time adapter and the direct map-path call.
        equal(ops[0xa09][0], 'call')
        adapter = int(ops[0xa09][1], 16)
        code = t.code(adapter)
        equal(len(code), 17)
        equal(code[:3], b'\x48\x8d\x15')
        ptr = adapter+7+struct.unpack_from('<i', code, 3)[0]
        equal(t.read('.rodata', ptr, 4), b'Time')
        equal(instructions(t, adapter)[7], ('mov', 'ecx, 4'))
        branch, dest = instructions(t, adapter)[12]
        equal(branch, 'jmp')
        outer = int(dest, 16)
        equal(instructions(t, outer)[0x3c], ops[0x1141])
        equal(ops[0x1141][0], 'call')
        print('caller', hex(p), hex(p+0x6cd), hex(a), role, 'schedule', hex(schedule),
              'time', hex(adapter), code.hex(), hex(ptr), hex(outer), ops[0x1141])
        fn, = [f for obj in objs for f in obj.funcs if len(f[1]) == 7049 and
               '9TwapState' in f[0] and '9any_inner' in f[0] and role+'Market' in f[0]]
        ref = t.code(p)
        equal(len(ref), 7037)
        reject(equal, len(ref), len(fn[1]))
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        src = [(op, arg) for i, n, op, arg in md.disasm_lite(fn[1], 0) if 0x9fe <= i <= 0xa15]
        equal([op for op, arg in src], ['lea', 'mov', 'mov', 'mov', 'call'])
        print('unmatched parent', len(fn[1]), sha(fn[1]), len(ref), sha(ref),
              fn[1][0x9fe:0xa1a].hex(), ref[0x9fe:0xa0e].hex())
    return markets


def compare(t, a, obj, fn, col):
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    n = len(raw)
    equal((offset, len(ref), len(fields)), (0, n, ROWS[n][1]))
    equal(obj.bytes(idx), raw)
    print('FDE', hex(a), hex(a+n), name)
    plain_frame(t, obj, fn, a)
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
                edge(t, symbol, dest, k)
        dest = bindings[symbol]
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
    for p in ('README.md', 'layout.txt', 'states.py', 'offline.log', 'windows.json', 'bodies.bin'):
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

    markets = parents(t, objs)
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
    equal(len(set(t.raw.values())), 1)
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
                 boundary_basis='Complete #115 orderbook reader FDE, CFI, no LSDA and rustc 1.95.0 post-ThinLTO '
                                'STT_FUNC with target-assisted ELF placement')
        check(shard[a] in (prior, w), 'prior candidate')
        changes[w['id']] = w
        metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                            placed_equal=n, fields=len(fn[2])))
        blob.extend(out)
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
