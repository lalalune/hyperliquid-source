"""RE-006 #3915. Statically place TWAP trackers and next-slice serializers."""
import argparse
from collections import Counter
import json
import runpy
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
ITEMS = ROOT/'research/work-items'
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-006-twap-heap-38cb000'
PREFIX = 'node115-re006-twap-heap-'
sys.path.insert(0, str(ITEMS/'RE-006-twap-duration-391ac90'))
import writers
from writers import (SHA, Target, byte_windows_io, check, equal, flip, instructions, reject, sha)
# The earlier probes use overlapping top-level module names.
saved = {k: sys.modules.pop(k) for k in ("book", "verify", "link") if k in sys.modules}
tracker = runpy.run_path(str(ITEMS/"RE-006-i3915-tracker-link/tracker.py"))
sys.modules.update(saved)
KEYS, WAVE2, extract, prior, unwind = (tracker[key] for key in ("KEYS", "WAVE2", "extract", "prior", "unwind"))

# Parent, site, tracker, heap collector, paths from the state and waiting collectors.
PATHS = [
    (0x2895bb0, 0x2895d68, 0x2d296a0, 0x2265c20,
     [0x224a5a0, 0x228e130, 0x2234310, 0x2287120, 0x2d28a20],
     [0x225f1f0, 0x228faf0, 0x220c040, 0x228a150, 0x2d2a1d0]),
    (0x4201050, 0x4201208, 0x38c8100, 0x4135f20,
     [0x41327a0, 0x41bb030, 0x41574b0, 0x41be220, 0x38c66f0],
     [0x416b900, 0x41c4df0, 0x413a500, 0x41ba090, 0x38c8f90]),
    (0x2895f10, 0x2896044, 0x2d28e70, 0x2230160,
     [0x2228e60, 0x22577a0, 0x2d28220], [0x21fb580, 0x2200890, 0x2d2ac00]),
    (0x3d2f6f0, 0x3d2f72c, 0x38c7bd0, 0x415f880,
     [0x4187e90, 0x414b0c0, 0x38c7640], [0x4137930, 0x4184f60, 0x38c9340]),
    (0x4200e90, 0x4200fc4, 0x38c8540, 0x415f880,
     [0x41320d0, 0x417cff0, 0x38c6d60], [0x413c060, 0x4129070, 0x38c9a60]),
]
HEAP = {
    0x38cb000: [0x3d4f6d0, 0x3d50270, 0x7a1522, 0x41c6110, 0x41b0a80, 0x459fa4,
                0x41c6110, 0x7c80a4, 0x419f260, 0x7a1531, 0x41c6110, 0x3d517e0],
    0x38ca9a0: [0x41b0e20, 0x7c80a4, 0x41a0bd0, 0x3d51450]+[0x43bd910]*7,
}


def edges(t, p, child):
    sites = [p+i for i, op in instructions(t, p).items() if op == ('call', hex(child))]
    check(sites, 'absent edge')
    print('edge', hex(p), len(t.code(p)), sha(t.code(p)), list(map(hex, sites)), hex(child))
    return len(sites)


def collector_objects(run):
    found = {}
    for p in sorted(Path('work/i75/tr-'+run+'/release/deps').glob(
            'orderbook_rmp_wave3-*.orderbook_rmp_wave3.*.rcgu.o')):
        if not p.read_bytes().startswith(b'\x7fELF'):
            continue
        for name, raw, *_ in writers.census.Obj(p).funcs:
            if 'collect_map' in name or 'collect_seq' in name:
                check(name not in found, 'ambiguous collector')
                found[name] = raw
    return found


def trackers(t, shard):
    objects = collector_objects('a')
    equal(objects, collector_objects('b'))
    funcs = extract(Path('work/i75/tr-a'))
    equal(funcs, extract(Path('work/i75/tr-b')))
    seq = extract(Path('work/i75/tr-seq-a'))
    equal(seq, extract(Path('work/i75/tr-seq-b')))
    other = collector_objects('seq-a')
    equal(other, collector_objects('seq-b'))
    for shape, (_, raw, rels, cie, fde) in sorted(funcs.items()):
        _, alt, refs, alt_cie, alt_fde = seq[shape]
        equal((alt, alt_cie, alt_fde[8:]), (raw, cie, fde[8:]))
        changed = []
        for (i, k, ad, sym), (j, kind, add, target) in zip(rels, refs, strict=True):
            equal((i, k, ad), (j, kind, add))
            if k == 2:
                equal(sym, target)
            elif 'collect_map' in sym:
                check('collect_seq' in target, 'sequence control')
                equal(len(other[target]), 670)
                changed.append(i)
        equal(changed, [477, 771] if shape[0] else [451, 709])
        print('map vs sequence', shape, sha(raw), changed, 'sequence collectors 670')
    for parent, site, a, collector, state, waiting in PATHS:
        op = 'jmp' if a == 0x38c7bd0 else 'call'
        equal(instructions(t, parent)[site-parent], (op, hex(a)))
        print('incoming', hex(parent), hex(site), op, hex(a))
        owned, ext = len(t.code(a)) == 1074, a >= 0x3800000
        for path in (state, waiting):
            for p, dst in zip(path, path[1:]):
                edges(t, p, dst)
            row = shard[path[-1]]
            src = row['source']
            off = src['offset']
            end = off+row['end']-row['start']
            equal((ROOT/src['path']).read_bytes()[off:end], t.code(path[-1]))
            equal(row['relocations'], None)
        for path in (state, waiting):
            first = next(arg for op, arg in instructions(t, path[0]).values() if op == 'call')
            equal(writers.ROLES[int(first, 16)], 'write_array_len')
            print('collector first call', hex(path[0]), first, 'write_array_len')
        equal(len(t.code(collector)), 844)
        borrowed, value = (0x38cb000, 0x38ca9a0) if ext else (0x2d2be70, 0x2d2c350)
        equal(edges(t, collector, value), 4 if owned else 1)
        if not owned:
            equal(edges(t, collector, borrowed), 3)
        base = 0x7a14e7 if ext else 0x616c16
        equal(t.read('.rodata', base, 52), b''.join(KEYS))
        dests = [collector, state[0], waiting[0]]
        rec, original = prior(t, WAVE2, a)
        name, raw, rels, cie, fde = funcs[owned, ext]
        equal(raw, original)
        equal([(i, k, add) for i, k, add, _ in rels],
              [(r['offset'], r['kind'], r['addend']) for r in rec['relocations']])
        print('FDE', hex(a), hex(a+len(raw)), name)
        unwind(t, a, cie, fde)
        out = bytearray(raw)
        slots = []
        for i, k, add, sym in rels:
            equal((add, raw[i:i+4]), (-4, bytes(4)))
            if k == 2:
                dst = base+b''.join(KEYS).index(sym)
                equal(t.read('.rodata', dst, len(sym)), sym)
                equal(raw[i-3:i], bytes.fromhex('0f1005' if owned else '488d35'))
                role = sym.decode()
            else:
                equal((k, raw[i-1]), (4, 232))
                if 'collect_seq' in sym or 'collect_map' in sym:
                    equal('collect_seq' in sym, not slots)
                    role = 'collect_'+KEYS[len(slots)].decode()
                    dst = dests[len(slots)]
                    slots.append(i)
                    source = objects[sym]
                    check(len(source) != len(t.code(dst)), 'reassess collector')
                    print('collector gap', role, len(source), sha(source), hex(dst),
                          len(t.code(dst)), sha(t.code(dst)))
                else:
                    role, = [r for r in ('write_map_len', 'write_array_len', 'write_str',
                                         'do_reserve_and_handle') if r in sym]
                    dst = dict(write_map_len=(0x25e7670, 0x3d4f6d0),
                               write_array_len=(0x25e7940, 0x3d50270),
                               write_str=(0x25e8750, 0x41c6110),
                               do_reserve_and_handle=(0x231e050, 0x43bd910))[role][ext]
                    equal(writers.ROLES[dst], role)
                equal(instructions(t, a)[i-1], ('call', hex(dst)))
            struct.pack_into('<i', out, i, dst+add-a-i)
            print('RELA', i, k, add, role, hex(dst))
        equal(len(slots), 3)
        ref = t.code(a)
        equal(out, ref)
        reject(equal, out[:-1], ref)
        reject(equal, out+b'\0', ref)
        for i in range(len(out)):
            reject(equal, flip(out, i), ref)
        for i, dst in zip(slots[1:], reversed(dests[1:])):
            bad = bytearray(out)
            struct.pack_into('<i', bad, i, dst-4-a-i)
            reject(equal, bad, ref)
        wrong = funcs[owned, not ext][1]
        diff = [i for i in range(len(raw)) if wrong[i] != raw[i]]
        equal(diff, [185, 186, 496, 497] if owned else [181, 182, 469, 470])
        print('opposite map differs', diff)
        diff = [i for i in range(len(raw)) if raw[i] != ref[i]]
        print('raw', sha(raw), len(raw)-len(diff), 'diff', diff, 'placed', sha(out), 'diff []')
        yield a, raw, bytes(out), len(raw)-len(diff), len(rels)


def compare(t, shard):
    build = writers.Build('heap')
    stats = Counter()
    writers.ROLES.update({0x419f260: 'write_address', 0x41a0bd0: 'write_address'})
    for a in HEAP:
        (obj, fn), = [(o, f) for o, f in build.functions if 'NextSlice' in f[0]
                      and len(f[1]) == len(t.code(a))]
        out, count = writers.place(t, build, a, fn, obj, HEAP, stats)
        yield a, fn[1], out, count, len(fn[2])
    for h in sorted(stats['helpers']):
        print('helper', *h)
    yield from trackers(t, shard)


def register(changes):
    equal(ROOT/REL, HERE)
    sys.path.insert(0, str(ITEMS/'RE-006-node115-orderbook-fde-rebuild'))
    import register as registry
    registry.PACKET, registry.PREFIX = REL, PREFIX
    registry.PINNED = ('README.md', 'windows.json', 'bodies.bin', 'raw.bin',
                       'heap.py', 'build.sh', 'offline.log')
    registry.main()
    byte_windows_io.replace_windows(ROOT, changes)


def run(args):
    print('Linux x86-64 #115', SHA)
    t = Target()
    check(__debug__, 'sibling checks require assertions')
    shard = {w['start']: w for w in json.loads(
        Path('research/byte-windows/fp-orderbook.json').read_bytes())['windows']}
    changes, additions, metrics = {}, [], []
    raw_blob, placed = bytearray(), bytearray()
    for a, raw, out, count, fields in compare(t, shard):
        src = dict(path=REL+'/bodies.bin', encoding='binary', offset=len(placed), body_sha256=sha(out))
        basis = 'Complete #115 FDE and post-ThinLTO rustc 1.95.0 STT_FUNC with target-assisted placement'
        if a in HEAP:
            additions.append(dict(id=PREFIX+f'{a:x}', component='orderbook', target='node115',
                start=a, end=a+len(out), label=f'MessagePack next_slice_time, user, twap_id ({a:#x})',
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
    equal((len(additions), len(changes)), (2, 5))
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
