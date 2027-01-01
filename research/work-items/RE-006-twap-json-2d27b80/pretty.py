"""Pretty JSON TWAP states, triggers and orders in two regions."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-twap-json-2d27b80'
BASE = ITEMS/'RE-001-node115-residual-twap-json'
PREFIX = 'node115-re006-pretty-state-'
sys.path.insert(0, str(ITEMS/'RE-006-twap-duration-391ac90'))
from writers import (SHA, Target, byte_windows_io, check, equal, flip, instructions, reject, sha)

# Sequence, site, state, spec, independent order caller, asset, decimal, table.
LOWER = [
    (0x256d980, 0x256dd7d, 0x2d27b80, 0x2d2b7f0, 0x2d2a970, 0x25b0f10, 0x2e06970, 0x616eed),
    (0x254b440, 0x254b83d, 0x2d27ed0, 0x2d2ba60, 0x2d2b240, 0x2590000, 0x243c060, 0x5ee1da),
]
EXTRA = {0x7a0454: 0x6168ce, 0x7a0455: 0x6168cb, 0x7a0456: 0x6168cf, 0x7a0457: 0x6168d0,
         0x4592eb0: 0x2506190, 0x4646890: 0x259c340, 0x4649110: 0x258e660}


def validate(t, m):
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    rela = t.elf.get_section_by_name('.rela.dyn')
    symtab = t.elf.get_section(rela['sh_link'])
    t.imports = {}
    for addr, info, addend in struct.iter_unpack('<QQq', rela.data()):
        if addr in m['SLOTS'] and info & 0xffffffff == 6:
            equal((info & 0xffffffff, addend, symtab.get_symbol(info >> 32).name), m['SLOTS'][addr])
            check(addr not in t.imports and addr not in t.rel, 'duplicate slot')
            t.imports[addr] = 'memcpy'
    equal(t.imports, {0x64df508: 'memcpy'})
    print('GLOB_DAT', hex(0x64df508), 'memcpy')
    for slot, (k, dest, _) in m['SLOTS'].items():
        if k == 8:
            equal(t.rel[slot], dest)
            print('RELATIVE', hex(slot), hex(dest), sha(t.code(dest)))
    sec = t.elf.get_section_by_name('.data.rel.ro')
    t.sections[sec.name] = sec['sh_addr'], sec.data()
    for ptr, coords in m['LOCATIONS'].items():
        raw = t.read(sec.name, ptr, 24)
        equal(struct.unpack('<QQII', raw), (0, 59, *coords))
        equal(t.rel[ptr], 0x449ad3)
        path = t.read('.rodata', t.rel[ptr], 59)
        check(path.endswith(b'/serde_json/src/ser.rs'), 'Location path')
        print('Location', hex(ptr), coords, sha(path))
    for parent, site, state, spec, order, asset, decimal, table in LOWER:
        for a, i, dst in ((parent, site-parent, state), (state, 305, spec),
                          (order, 0x18c, spec), (spec, 0xd4, asset), (asset, 0x4f, decimal)):
            equal(instructions(t, a)[i], ('call', hex(dst)))
            print('edge', hex(a), hex(a+i), hex(dst), t.code(a)[i:i+5].hex())
        equal(instructions(t, decimal)[0x22][0], 'lea')
        equal(decimal+0x29+struct.unpack_from('<i', t.code(decimal), 0x25)[0], table)
        equal(t.read('.rodata', table, 200), b''.join(f'{n:02}'.encode() for n in range(100)))
        print('pairs', hex(table))


def place(t, a, b, refs, mapping):
    out = bytearray(b)
    target = t.code(a)
    equal(len(target), len(b))
    print('FDE', hex(a), hex(a+len(b)), 'object', sha(b))
    ops = instructions(t, a)
    keys = bytearray()
    for r in refs:
        i, k, ad, old = (r[tag] for tag in ('offset', 'type', 'addend', 'expected'))
        dst = mapping.get(old, old)
        equal((ad, b[i:i+4]), (-4, bytes(4)))
        if k == 2:
            if 'literal' in r:
                value = t.read('.rodata', dst, 1)
                equal(value, r['literal'].encode())
                keys.extend(value)
            elif 'serde_json_line_column' in r:
                before = t.read('.data.rel.ro', old, 24)
                equal(before, t.read('.data.rel.ro', dst, 24))
                equal(t.rel[old], t.rel[dst])
            else:
                equal(t.read('.rodata', dst, 40), b'internal error: entered unreachable code')
        elif k == 4:
            equal(ops[i-1], ('call', hex(dst)))
            print('callee', hex(dst), len(t.code(dst)), sha(t.code(dst)))
        else:
            equal(k, 9)
            equal(old, dst)
            if dst in t.imports:
                equal(r['symbol'], t.imports[dst])
            else:
                check(dst in t.rel, 'GOT')
        struct.pack_into('<i', out, i, dst+ad-a-i)
        print('RELA', i, k, ad, hex(dst), r.get('literal') or r['symbol'].split('17h')[0].split('.llvm.')[0])
    equal(keys, {595: b'ap', 656: b'utsT', 840: b'ustneES', 821: b'ustneS'}[len(b)])
    equal(out, target)
    reject(equal, out[:-1], target)
    reject(equal, out+b'\0', target)
    for i in range(len(out)):
        reject(equal, flip(out, i), target)
    diff = [i for i in range(len(b)) if b[i] != out[i]]
    print('diff', diff, 'placed', sha(out), 'diff []')
    return bytes(out), len(b)-len(diff)


def compare(t, m):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    equal(sha(data), SHA)
    old = json.loads((BASE/'comparison.json').read_bytes())['records']
    blob = (BASE/'bodies.bin').read_bytes()
    for cases, outer, label, size in [
            (m['CASES'], False, '', 595), (m['CASES'], True, 'order-', 656),
            (m['SLICES'], False, 'slice-', 595), (m['SLICES'], True, 'slice-order-', 656)]:
        pair = []
        for case in cases:
            market, trigger, order, site, spec, seq, entry = case
            a = order if outer else trigger
            before, = [r for r in old if r['start'] == a]
            pos = before['source_offset']
            results = [m['measure'](ROOT/f'work/i75orders/{label}{run}-{market}', case, data,
                                    t.frames, pos, outer) for run in ('first', 'repeat')]
            check(results[0] == results[1], 'order build pair')
            r, raw = results[0]
            equal(raw, blob[pos:pos+size])
            equal(r['cfi']['target'], before['cfi']['target'])
            print('incoming', hex(entry if outer else site), 'CFI', r['cfi'])
            for va, item in r['controls'].items():
                print('helper', va, item['source_length'], item['target_length'], item['source_sha256'],
                      item['target_sha256'], 'qualified' if 'comparison' in item else 'extent')
            refs = r['relocations']
            out, count = place(t, a, raw, refs, {})
            if outer:
                equal(instructions(t, seq)[entry-seq], ('call', hex(order)))
                equal(instructions(t, order)[site-order], ('call', hex(trigger)))
                equal(instructions(t, order)[396], ('call', hex(spec)))
                print('chain', hex(seq), hex(order), hex(trigger), hex(spec))
            pair.append((a, raw, r['symbol'], refs, out))
            yield a, raw, out, count, len(refs)
        (a, raw, symbol, left, out), (b, other, twin, right, second) = pair
        equal(raw, other)
        check(symbol != twin and out != second, 'distinct twins')
        changes = [x['offset'] for x, y in zip(left, right, strict=True)
                   if x['expected'] != y['expected']]
        equal(changes, [299, 397] if outer else [])
        print('twins', hex(a), hex(b), 'different referents', changes)
        for i in changes:
            bad = bytearray(out)
            alt = b+i+4+struct.unpack_from('<i', second, i)[0]
            struct.pack_into('<i', bad, i, alt-a-i-4)
            reject(equal, bad, t.code(a))
    for case in m['STATES']:
        market, a, size, spec = case[:4]
        before, = [r for r in old if r['start'] == a]
        results = [m['measure'](ROOT/f'work/i75pretty/state-{run}-{market}', case, data,
                                t.frames, before['source_offset'], False) for run in ('first', 'repeat')]
        check(results[0] == results[1], 'build pair')
        r, raw = results[0]
        pos = before['source_offset']
        equal(raw, blob[pos:pos+size])
        equal(r['cfi']['target'], before['cfi']['target'])
        print('incoming', hex(case[4]), hex(case[5]), 'CFI', r['cfi'])
        for va, item in r['controls'].items():
            print('helper', va, item['source_length'], item['target_length'], item['source_sha256'],
                  item['target_sha256'], 'qualified' if 'comparison' in item else 'extent')
        refs = r['relocations']
        out, count = place(t, a, raw, refs, {})
        yield a, raw, out, count, len(refs)
        if size == 821:
            continue
        for _, _, dst, child, *_ in LOWER:
            mapping = {**m['EARLY'], **EXTRA, spec: child}
            f = t.frames[dst]
            equal(f['lsda'], None)
            src = bytearray.fromhex(r['cfi']['target'])
            equal(t.read('.eh_frame', f['cie'], 24), t.read('.eh_frame', t.frames[a]['cie'], 24))
            struct.pack_into('<Ii', src, 4, f['fde']+4-f['cie'], dst-f['fde']-8)
            equal(t.read('.eh_frame', f['fde'], len(src)), src)
            print('CFI', hex(f['fde']), src.hex())
            out, count = place(t, dst, raw, refs, mapping)
            if dst == LOWER[0][2]:
                first = out
            else:
                delta = [i for i in range(size) if out[i] != first[i]]
                # Different base addresses change all RIP displacements. Compare referents.
                def targets(data, va):
                    return [va+i+4+struct.unpack_from('<i', data, i)[0]
                            for i in (r['offset'] for r in refs)]
                left, right = targets(first, LOWER[0][2]), targets(out, dst)
                equal([r['offset'] for r, x, y in zip(refs, left, right) if x != y], [306])
                print('twins', len(delta), 'raw differences, one different referent at +306')
            yield dst, raw, out, count, len(refs)


def register(changes):
    equal(ROOT/REL, HERE)
    sys.path.insert(0, str(ITEMS/'RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin',
                       'pretty.py', 'build.sh', 'offline.log')
    registry.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA)
    t = Target()
    check(__debug__, 'sibling checks require assertions')
    m = runpy.run_path(str(BASE/'check.py'))
    validate(t, m)
    shard = {w['start']: w for w in json.loads(
        Path('research/byte-windows/fp-orderbook.json').read_bytes())['windows']}
    changes, additions, metrics = {}, [], []
    raw_blob, placed = bytearray(), bytearray()
    for a, raw, out, count, fields in compare(t, m):
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(placed), body_sha256=sha(out))
        basis = 'Complete #115 FDE and post-ThinLTO rustc 1.95.0 STT_FUNC with target-assisted placement'
        if a in (0x2d27b80, 0x2d27ed0):
            additions.append(dict(id=PREFIX+f'{a:x}', component='orderbook', target='node115',
                start=a, end=a+len(out), label=f'TwapState pretty JSON with explicit E key ({a:#x})',
                target_body_sha256=sha(out), source_kind='Independent Rust 1.95.0 rebuild',
                source=src, boundary_basis=basis, evidence=REL+'/windows.json', relocations=None))
        else:
            prior = shard[a].get('prior_candidate', shard[a])
            equal((prior['source']['body_sha256'], prior['target_body_sha256']), (sha(raw), sha(out)))
            w = dict(prior, prior_candidate=prior, source=src, evidence=REL+'/windows.json',
                     relocations=None, boundary_basis=basis)
            check(shard[a] in (prior, w), 'different prior')
            changes[w['id']] = w
        metrics.append(dict(start=a, raw_sha256=sha(raw), raw_equal=count,
                            placed_equal=len(out), fields=fields))
        raw_blob.extend(raw)
        placed.extend(out)
    equal((len(additions), len(changes)), (2, 10))
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=additions,
                  replacements=list(changes.values()), comparisons=metrics)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    for path, data in [('windows.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('raw.bin', raw_blob), ('bodies.bin', placed)]:
        if args.generate:
            (HERE/path).write_bytes(data)
        equal((HERE/path).read_bytes(), data)
    if args.register:
        register(changes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--generate', action='store_true')
    mode.add_argument('--register', action='store_true')
    run(parser.parse_args())
