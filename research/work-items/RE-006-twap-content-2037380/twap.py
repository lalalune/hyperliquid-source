"""Place #115 TWAP Content readers and follow the two field-visitor branches."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent/'RE-006-wire-content-205bdd0'))
from wire import (SHA, BASE, SHARD, Target, byte_windows_io, census, check, equal, flip,
                  instructions, key, reject, sha, unwind, capstone, elftools,
                  load, data_ref, callee)
from readers import plain_frame

# Parent, struct reader, string key, owned bytes key, conversion call.
PATHS = [
    (0x292b470, 0x2037380, 0x2868b80, 0x2844670, 140),
    (0x3c4b690, 0x3a39b90, 0x3bcff30, 0x3b9d730, 120),
    (0x292b300, 0x20b9ac0, 0x2868c80, 0x2846150, 135),
    (0x3c4b540, 0x39d5fd0, 0x3bcfe30, 0x3b9cdb0, 115),
]


def caller(t, p, reader, convert):
    code = t.code(p)

    def rip(i):
        return p+i+4+struct.unpack_from('<i', code, i)[0]

    ops = instructions(t, p)
    equal(code[20:23], bytes.fromhex('488d15'))
    equal(code[27:30], bytes.fromhex('4c8d05'))
    equal(ops[44], ('mov', 'r9d, 0xc'))
    equal(ops[50], ('call', hex(reader)))
    name, fields = rip(23), rip(30)
    equal(t.read('.rodata', name, 13), b'TwapWireSerde')
    keys = []
    for i in range(fields, fields+192, 16):
        n, = struct.unpack('<Q', t.read('.data.rel.ro', i+8, 8))
        keys.append(t.read('.rodata', t.rel[i], n).decode())
    equal(keys, 'a asset b isBuy s sz r reduceOnly m minutes randomize t'.split())
    equal(code[convert:convert+2], b'\xff\x15')
    equal(rip(convert+2), 0x64e4d00)
    equal(t.rel[0x64e4d00], 0x3be4ba0)
    equal(ops[convert+11], ('cmp', 'eax, 0x1a2'))
    print('caller', hex(p), hex(p+50), hex(reader), hex(name), hex(fields), keys,
          'convert', hex(p+convert), hex(rip(convert+2)), hex(t.rel[0x64e4d00]))


def dispatch(t, obj, fn, a, symbol, base):
    idx = symbol['st_shndx']
    keys = len(fn[1]) in (247, 452)
    offsets = [0, 40] if keys else [0, 60, 100, 180]
    size = 120 if keys else 208
    equal([ad+4 for _, _, s, ad in fn[2] if key(obj, s) == key(obj, symbol)], offsets)
    equal(obj.bytes(idx), bytes(size))
    equal(sorted(obj.relocs[idx]), list(range(0, size, 4)))
    bounds = set(instructions(t, a))
    out = bytearray()
    for i in range(0, size, 4):
        k, label, ad = obj.relocs[idx][i]
        equal((k, label['st_shndx'], label['st_value']), (2, fn[3], 0))
        origin = max(j for j in offsets if j <= i)
        check(origin+ad-i in bounds, 'invalid case')
        out.extend(struct.pack('<i', a+ad-base-i))
    ref = t.read('.rodata', base, size)
    equal(out, ref)
    for i in range(0, size, 4):
        reject(equal, flip(out, i), ref)
    if len(fn[1]) == 247:
        ops = instructions(t, a)
        equal(ops[3], ('dec', 'rdx'))
        equal(ops[6], ('cmp', 'rdx, 9'))
        equal(ops[10], ('ja', hex(a+0xdc)))
        equal(ops[0x29], ops[10])
        equal(ops[0xdc], ('mov', 'cl, 6'))
        # Offsets relative to the containing function for both nested switches.
        cases = [base+(40 if i >= 10 else 0)+d-a
                 for i, (d,) in enumerate(struct.iter_unpack('<i', ref))]
        equal(cases[:10], [32, 150, 220, 220, 63, 220, 166, 220, 194, 112])
        tags = {0xe5: 0, 0x67: 1, 0x9d: 2, 0x8d: 3, 0xb9: 4, 0xee: 5, 0xdc: 6}
        for off, tag in tags.items():
            equal(ops[off], ('mov', f'cl, {tag}') if tag else ('xor', 'ecx, ecx'))
        short = {chr(97+i): tags[d] for i, d in enumerate(cases[10:])}
        equal(short, {chr(i): 'absrmt'.find(chr(i)) if chr(i) in 'absrmt' else 6
                      for i in range(97, 117)})
        print('length and key dispatch', hex(a), cases, short)
    print('dispatch', hex(base), offsets, size//4, out.hex())


def compare(t, a, obj, fn, col):
    name, raw, fields, idx, offset = fn
    n = len(raw)
    ref = t.code(a)
    equal((offset, len(ref), len(fields)), (0, n, {7095: 120, 5416: 124, 247: 2, 452: 3}[n]))
    equal(obj.bytes(idx), raw)
    print('FDE', hex(a), hex(a+n), name)
    (plain_frame if n < 500 else unwind)(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s).removeprefix('unlikely.')
        check(k in (2, 4, 9) and raw[i:i+4] == bytes(4), 'RELA')
        mask.update(range(i, i+4))
        if symbol not in bindings:
            equal(ad, -4)
            dest = 0x64df4a0 if n == 452 and i == 427 else t.labels[n, i][col]
            bindings[symbol] = dest
            print('bind', hex(i), hex(dest), symbol)
            if symbol.startswith('.rodata.') and k == 2 and len(obj.relocs[s['st_shndx']]) > 1:
                dispatch(t, obj, fn, a, s, dest)
            elif k == 2 and symbol not in t.functions:
                data_ref(t, obj, fn, a, i, s, dest)
            else:
                callee(t, symbol, dest, k)
        dest = bindings[symbol]
        struct.pack_into('<i', out, i, dest+ad-a-i)
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), sum(size == n for size, _ in t.labels)+(n == 452))
    equal(len(mask), 4*len(fields))
    equal(out, ref)
    reject(equal, out[:-1], ref)
    reject(equal, out+b'\x00', ref)
    for i in range(n):
        reject(equal, flip(bytes(out), i), ref)
    for i, *_ in fields:
        bad = bytearray(out)
        struct.pack_into('<i', bad, i, struct.unpack_from('<i', bad, i)[0]+8)
        reject(equal, bad, ref)
    diff = [i for i in range(n) if raw[i] != ref[i]]
    check(set(diff) <= mask, 'non-RELA')
    print('object', sha(raw), 'diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), n-len(diff)


def register(changes):
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    for p in ('README.md', 'layout.txt', 'twap.py', 'build.sh', 'offline.log', 'windows.json', 'bodies.bin'):
        pins[REL+'/'+p] = sha((HERE/p).read_bytes())
    byte_windows_io.replace_windows(ROOT, changes, evidence_sha256=pins)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/types.rs'):
        print(path, sha((BASE/'wires'/path).read_bytes()))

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
        equal(len(values), 2 if size > 500 else 4)
        t.labels[size, off] = values
    one = load(args.first)
    for f, g in zip(one, load(args.second), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('17 paired post-ThinLTO CGUs equal')
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.owners = {fn[0]: o for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    fp = ROOT/'research/byte-windows/fp-orderbook.json'
    shard.update({w['start']: w for w in json.loads(fp.read_bytes())['windows']})
    for col, (p, reader, string, buf, convert) in enumerate(PATHS):
        caller(t, p, reader, convert)
        error = 'rmp_serde::decode::Error' if col < 2 else 'serde_json::error::Error'
        n = 7095 if col < 2 else 5416
        calls = instructions(t, reader)
        for a, size, method in [(reader, n, 'deserialize_struct'), (string, 247, 'visit_str'),
                                (buf, 452, 'visit_byte_buf')]:
            fn, = [f for f in t.functions.values() if len(f[1]) == size and 'TwapWireSerde' in f[0]
                   and method in f[0] and error in census.demangle([f[0]])[0]]
            obj = t.owners[fn[0]]
            if a == reader:
                parent = fn
                equal(census.demangle([fn[0]])[0], old[a]['symbol'])
                equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
            else:
                sites = [i for i, op in calls.items() if op == ('call', hex(a))]
                equal(len(sites), 2 if size == 247 else 1)
                equal(sites, [i-1 for i, k, s, ad in parent[2] if k == 4 and s.name == fn[0]])
                print('key calls', hex(a), [hex(reader+i) for i in sites])
            out, count = compare(t, a, obj, fn, col % 2 if a == reader else col)
            if a == buf:
                equal(t.coverage[a]['component'], 'foundation')
                print('foundation witness only', hex(a), count, size)
                continue
            prior = shard[a].get('prior_candidate', shard[a])
            equal(prior['component'], 'orderbook')
            equal(prior['source']['body_sha256'], sha(fn[1]))
            equal(prior['target_body_sha256'], sha(out))
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
            w = dict(prior, prior_candidate=prior, source=src, evidence=REL+'/windows.json',
                     relocations=None, boundary_basis='Complete #115 FDE, CFI and rustc 1.95.0 '
                     'post-ThinLTO STT_FUNC with target-assisted ELF placement')
            check(shard[a] in (prior, w), 'prior candidate')
            changes[w['id']] = w
            metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                                placed_equal=size, fields=len(fn[2])))
            blob.extend(out)
    equal(len(changes), 8)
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
