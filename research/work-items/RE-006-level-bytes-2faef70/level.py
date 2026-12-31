"""Compare the two orderbook Level byte-sequence visitors in Linux x86-64 #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone
import elftools

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
BASE = ITEMS/'RE-008-alt-exchange-book-records'
REL = 'research/work-items/RE-006-level-bytes-2faef70'
sys.path.insert(0, str(ITEMS/'RE-006-twap-seq-1846b90'))
from tracker import (SHA, SHARD, Target, byte_windows_io, census, check, datum, equal,
                     flip, helper, key, known, load, reject, sha, unwind)

ROWS = [(0x2faef70, 0x30cd250), (0x2faf530, 0x31aa9b0)]


def tree(t, name, dest):
    equal(known(t, dest)['component'], 'foundation')
    _, raw, fields, _, _ = t.functions[name]
    ref = t.code(dest)
    equal((len(raw), len(ref)), (849, 849))
    mask = {i+j for i, k, _, _ in fields for j in range(4) if k in (2, 4, 9)}
    diff = [i for i, pair in enumerate(zip(raw, ref)) if pair[0] != pair[1]]
    equal(set(diff)-mask, {67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507})
    print('tree', hex(dest), sha(raw), sha(ref), 'diff', diff, 'fields', [i for i, *_ in fields])
    for i in (0x43, 0x1f4):
        for data, regs in [(raw, ['eax, 0', 'rdi, rbx']), (ref, ['rdi, rbx', 'eax, 0'])]:
            buf = data[i:i+8]
            ops = [(op, arg) for _, _, op, arg in capstone.Cs(
                capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(buf, i)]
            equal(ops, [('mov', arg) for arg in regs])
            print('gap', hex(i), buf.hex(), ops)


def compare(t, a, parent, obj, fn, col):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = [p-parent for p, n, op, arg in md.disasm_lite(t.code(parent), parent)
             if n == 5 and op == 'call' and arg == hex(a)]
    equal(edges, [0xac1])
    name, raw, fields, idx, offset = fn
    ref = t.code(a)
    equal((offset, len(ref), len(raw), len(fields)), (0, 1460, 1460, 22))
    equal(obj.bytes(idx), raw)
    print('caller', hex(parent), hex(parent+edges[0]), 'visitor', hex(a), hex(a+len(ref)), name)
    unwind(t, obj, fn, a)
    out, bindings, mask = bytearray(raw), {}, set()
    for i, k, s, ad in fields:
        symbol = key(obj, s)
        check(k in (2, 4, 9) and ad == -4 and raw[i:i+4] == bytes(4), 'RELA')
        if symbol not in bindings:
            role, values = t.labels[i]
            dest = values[col]
            bindings[symbol] = dest
            print('bind', role, hex(dest), symbol)
            if k == 2:
                datum(t, obj, s, dest, role)
            elif role == 'book_tree':
                tree(t, symbol, dest)
            else:
                helper(t, symbol, dest, role, k)
        dest = bindings[symbol]
        struct.pack_into('<i', out, i, dest+ad-a-i)
        mask.update(range(i, i+4))
        print('RELA', hex(i), k, ad, hex(dest))
    equal(len(bindings), len(t.labels))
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
    path = ITEMS/'RE-006-node115-orderbook-cancel-by-id-match/register.py'
    spec = importlib.util.spec_from_file_location('registrar', path)
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET, reg.PREFIX = REL, 'node115-re006-level-bytes-'
    reg.PINNED += ('level.txt', 'level.py', 'offline.log')
    reg.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA, 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for path in ('Cargo.toml', 'Cargo.lock', 'l/src/book.rs'):
        print(path, sha((BASE/'harness'/path).read_bytes()))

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
    for line in (HERE/'level.txt').read_text().splitlines():
        role, size, off, *values = line.split()
        equal((int(size), len(values)), (1460, len(ROWS)))
        t.labels[int(off, 16)] = role, [int(v, 16) for v in values]
    one = load(args.first, True)
    for f, g in zip(one, load(args.second, True), strict=True):
        check(not f.samefile(g) and f.read_bytes() == g.read_bytes(), 'build pair')
    print('16 paired post-ThinLTO CGUs equal')
    objs = [census.Obj(f) for f in one]
    t.functions = {fn[0]: fn for o in objs for fn in o.funcs}
    t.extern = {s.name: (o, s) for o in objs for s in o.st.iter_symbols()
                if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
    shard = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    old = {w['start']: w for w in json.loads((BASE/'census.json').read_bytes())['windows']}
    blob, changes, metrics = bytearray(), {}, []

    for col, (a, parent) in enumerate(ROWS):
        obj, fn = next((o, f) for o in objs for f in o.funcs if len(f[1]) == 1460 and
                       sha(f[1]) == old[a]['body_sha256'] and '10PerpMarket' in f[0])
        # The legacy census preserves the build-specific rmp_serde crate hash.
        def clean(name):
            return re.sub(r'\[[a-f0-9]{8,16}\]', '', name)
        equal(clean(census.demangle([fn[0]])[0]), clean(old[a]['symbol']))
        n = len(fn[1])
        equal([dict(offset=i, type=k, addend=ad) for i, k, _, ad in fn[2]], old[a]['relocations'])
        out, count = compare(t, a, parent, obj, fn, col)
        prior = shard[a].get('prior_candidate', shard[a])
        equal(prior['evidence'], str(BASE.relative_to(ROOT))+'/census.json')
        equal(prior['source']['body_sha256'], sha(fn[1]))
        equal(prior['target_body_sha256'], sha(out))
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out))
        w = dict(component='orderbook', target='node115', start=a, end=a+n,
                 id=prior['id'], label=prior['label'], prior_candidate=prior,
                 target_body_sha256=sha(out), source=src, source_kind='first-party clean-room rebuild',
                 evidence=REL+'/windows.json', relocations=None,
                 boundary_basis='Complete #115 Level visitor FDE, CFI, LSDA and rustc 1.95.0 post-ThinLTO '
                                'STT_FUNC with target-assisted ELF placement')
        check(shard[a] in (prior, w), 'prior candidate')
        changes[w['id']] = w
        metrics.append(dict(start=a, raw_sha256=sha(fn[1]), raw_equal=count,
                            placed_equal=n, fields=len(fn[2])))
        blob.extend(out)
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
