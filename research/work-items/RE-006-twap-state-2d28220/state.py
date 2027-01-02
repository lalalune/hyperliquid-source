"""Place the #115 TWAP state and order writers using their adjacent field writers."""
from collections import Counter
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
REL = 'research/work-items/RE-006-twap-state-2d28220'
FIRST = ITEMS/'RE-006-twap-duration-391ac90'
ORDERS = ITEMS/'RE-001-node115-residual-twap-orders'
PREFIX = 'node115-re006-twap-state-key-'
sys.path.insert(0, str(FIRST))
from writers import (Build, SHA, Target, byte_windows_io, check, equal, flip,
                     instructions, key, place, reject, rows, sha)

STATES = [(0x22577a0, 0x2257b58, 0x2d28220, 0x2d28480, 0x2e47ca0, 0x2e47250),
          (0x2287120, 0x2287258, 0x2d28a20, 0x2d286d0, 0x2e48dc0, 0x2e47ba0)]


def state(t, previous):
    build = Build('state')
    layout = {a: vals for a, *vals in rows('placements.txt')}
    letter, string, integer = layout[0x2e47020]
    equal(t.read('.rodata', letter, 2), b'ES')
    layout[0x2e47250] = [string, integer]
    layout[0x2e47ba0] = layout[0x2e47ac0]
    stats = Counter()
    for parent, site, a, twin, spec, helper in STATES:
        equal(instructions(t, parent)[site-parent], ('call', hex(a)))
        print('incoming', hex(parent), hex(site), hex(a))
        ops = instructions(t, a)
        equal(ops[450], ('mov', 'rcx, qword ptr [r15 + 0x38]'))
        equal(ops[467], ('call', hex(helper)))
        equal(ops[478], ('mov', 'rdx, qword ptr [r15 + 0x40]'))
        equal(len(t.code(a)), len(t.code(twin))+7)
        dests = layout[twin].copy()
        dests[dests.index(0x2e480f0 if a == 0x2d28220 else 0x2e485e0)] = spec
        j = dests.index(0x2e47020 if a == 0x2d28220 else 0x2e47ac0)
        dests[j:j+1] = [letter, helper]
        layout[a] = dests
        obj, fn = build.find(t, a, None, dests)
        check('TwapState' in fn[0], 'state type')
        fields = {i: (k, s, ad) for i, k, s, ad in fn[2]}
        equal(build.literal(obj, fields[457][1]), b'E')
        (ctrl, wrong), = [(o, f) for o, f in build.functions
                          if 'KeyControl' in f[0] and len(f[1]) == len(fn[1])]
        equal(wrong[1], fn[1])
        other, = [s for i, k, s, ad in wrong[2] if i == 457]
        equal(build.literal(ctrl, other), b'N')
        reject(equal, build.literal(ctrl, other), t.read('.rodata', letter, 1))
        print('control', len(wrong[1]), sha(wrong[1]), 'same object text, N rejected at +457')
        for dst in (spec, helper, dests[j+2]):
            sym = key(obj, fn[2][dests.index(dst)][2])
            (owner, child), = [(o, f) for o, f in build.functions if f[0] == sym]
            if dst != helper:
                equal(sha(child[1]), previous[dst]['raw_sha256'])
                print('field', hex(dst), sha(child[1]))
            else:
                placed, count = place(t, build, dst, child, owner, layout, stats)
                print('shared field witness only', hex(dst), count, len(placed))
        out, count = place(t, build, a, fn, obj, layout, stats)
        yield a, fn[1], out, count, len(fn[2])
    for item in sorted(stats.pop('helpers')):
        print('helper target, role, size, SHA, outside own RELA', *item)
    print('state and shared witnesses', dict(stats))


def relocate(t, a, raw, refs):
    out = bytearray(raw)
    for r in refs:
        i, k, ad = r['offset'], r['type'], r['addend']
        check(k in (2, 4, 9), 'PC-relative field')
        equal((raw[i:i+4], ad), (bytes(4), -4))
        struct.pack_into('<i', out, i, r['expected']+ad-a-i)
    ref = t.code(a)
    equal(out, ref)
    reject(equal, out[1:], ref)
    reject(equal, out+b'\0', ref)
    for i in range(len(out)):
        reject(equal, flip(out, i), ref)
    diff = [i for i in range(len(out)) if raw[i] != ref[i]]
    print('placed', hex(a), len(raw), sha(raw), 'raw diff', diff, sha(out), 'final diff []')
    return bytes(out), len(out)-len(diff)


def canonical(value):
    # Cross-check an earlier build whose crate hashes and CIE distances differ.
    if isinstance(value, list):
        return [canonical(x) for x in value]
    if not isinstance(value, dict):
        return value
    result = {k: canonical(v) for k, v in value.items()}
    if 'symbol' in value:
        name = re.sub(r'17h[0-9a-f]{16}E', '17hE', value['symbol'])
        name = re.sub(r'anon[.][0-9a-f]{32}[.][0-9]+', 'anon', name)
        result['symbol'] = re.sub(r'[.]llvm[.][0-9]+$', '', name)
    if set(value) == {'source', 'target'}:
        data = bytes.fromhex(value['source'])
        result['source'] = data[:4]+data[8:]
    return result


def orders(t, previous):
    check(__debug__, 'run without -O for the sibling checks')
    mod = runpy.run_path(str(ORDERS/'check.py'))
    doc, blob = mod['check'](ROOT/'work/i75tw')
    equal(doc['target_sha256'], SHA)
    equal(blob, (ORDERS/'bodies.bin').read_bytes())
    saved = json.loads((ORDERS/'comparison.json').read_bytes())
    check(canonical(doc) == canonical(saved), 'prior record drift')
    for market, dst in [('perp', 0x39195a0), ('spot', 0x391a840)]:
        from writers import census
        deps = ROOT/('work/i75tw/first-'+market+'/target/release/deps')
        objs = [census.Obj(p) for p in sorted(deps.glob('named-*.named.*.rcgu.o'))]
        names = {s.name: o.bytes(s['st_shndx']) for o in objs for s in o.st.iter_symbols()
                 if s.name.startswith('anon.') and isinstance(s['st_shndx'], int)}
        refs = doc['controls'][market][hex(dst)]['relocations']
        literals = [names[x['symbol']] for x in refs if x['symbol'].startswith('anon.')]
        equal(literals, [b'A', b'B'])
        for item in refs:
            if item['symbol'].startswith('anon.'):
                equal(names[item['symbol']], t.read('.rodata', item['expected'], 1))
        print('anonymous Side literals', hex(dst), literals)
    for r, old in zip(doc['records'], saved['records'], strict=True):
        a, n, pos = r['start'], r['end']-r['start'], r['source_offset']
        raw = blob[pos:pos+n]
        for k in ('start', 'end', 'caller', 'site', 'call_hex', 'source_body_sha256',
                  'target_body_sha256', 'fde', 'comparison'):
            equal(r[k], old[k])
        equal(r['cfi']['target'], old['cfi']['target'])
        print('order via', hex(r['caller']), hex(r['site']), r['call_hex'], r['cfi']['target'])
        for field, before in zip(r['relocations'], old['relocations'], strict=True):
            for k in ('offset', 'type', 'addend', 'expected'):
                equal(field[k], before[k])
            dst = field['expected']
            role = field.get('literal') or field['symbol'].split('17h')[0]
            if 'serialize_field' in role:
                child = doc['controls'][r['probe']][hex(dst)]
                equal(child['source_sha256'], previous[dst]['raw_sha256'])
                equal(child['target_sha256'], sha(t.code(dst)))
            print('RELA', field['offset'], field['type'], role, hex(dst))
        out, count = relocate(t, a, raw, r['relocations'])
        yield a, raw, out, count, len(r['relocations'])
    for key, item in sorted(doc['rmp_newtype_controls']['perp'].items()):
        a = int(key, 16)
        equal(doc['rmp_newtype_controls']['spot'][key]['body_hex'], item['body_hex'])
        print('address witness only', key, [hex(f['expected']) for f in item['relocations']])
        relocate(t, a, bytes.fromhex(item['body_hex']), item['relocations'])


def register(changes):
    equal(ROOT/REL, HERE)
    sys.path.insert(0, str(ITEMS/'RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin',
                       'state.py', 'build.sh', 'offline.log')
    registry.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA)
    t = Target()
    t.rel = {a: d for a, k, d in struct.iter_unpack('<QQq', t.elf.get_section_by_name(
        '.rela.dyn').data()) if k == 8}
    for name in ('src/twap.rs', 'src/main.rs', 'Cargo.lock', 'Cargo.toml'):
        print(name, sha((ROOT/'work/i75/notional/harness'/name).read_bytes()))
    previous = {w['start']: w for w in json.loads((FIRST/'windows.json').read_bytes())['comparisons']}
    shard = {w['start']: w for w in json.loads(
        Path('research/byte-windows/fp-orderbook.json').read_bytes())['windows']}
    changes, additions, metrics = {}, [], []
    raw_blob, placed = bytearray(), bytearray()
    for group in (state, orders):
        for a, raw, out, count, fields in group(t, previous):
            src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(placed), body_sha256=sha(out))
            basis = 'Complete #115 FDE and post-ThinLTO rustc 1.95.0 STT_FUNC with target-assisted placement'
            if group == state:
                additions.append(dict(id=PREFIX+f'{a:x}', component='orderbook', target='node115',
                    start=a, end=a+len(out), label=f'TwapState MessagePack with explicit E key ({a:#x})',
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
    equal((len(additions), len(changes)), (2, 4))
    report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), windows=additions,
                  replacements=list(changes.values()), comparisons=metrics)
    print('FDEs', len(metrics), 'raw, placed, fields',
          [sum(w[k] for w in metrics) for k in ('raw_equal', 'placed_equal', 'fields')])
    for path, data in [('windows.json', (json.dumps(report, indent=2)+'\n').encode()),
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
