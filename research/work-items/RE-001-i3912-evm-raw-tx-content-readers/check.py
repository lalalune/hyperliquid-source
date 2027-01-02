#!/usr/bin/env python3
"""Compare, register and recheck the two buffered-content readers of EvmRawTxAction of node #115.

check.py --build OUT [--write]   compare the objects build.sh left in OUT; with --write, store them
check.py [--register]            recheck the stored bodies, frames and callees (and write the registry shard)
Selection, relocation referents, corruption controls and registration are those of RE-008-fam-a-order-decoders.
"""
import argparse, collections, hashlib, importlib.util, json, re, runpy
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('fam_a_census', ROOT / 'research/work-items/RE-008-fam-a-order-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
census.SHARD = 'research/byte-windows/aw-evm-raw-tx-content.json'
census.CRATES = ('*',)
base = census.base
base.objects = lambda d, _: [p for p in sorted(Path(d).glob('*.rcgu.o')) if p.read_bytes()[:4] == b'\x7fELF']
peer = runpy.run_path(str(ROOT / 'research/work-items/RE-005-i3912-json-action-readers/check.py'))
U, OBJ, frames = (peer[k] for k in ('U', 'OBJ', 'frames'))
def sha(b):
    return hashlib.sha256(b).hexdigest()


def plain(symbol):
    """Legacy names end in a hash of the build directory."""
    return re.sub(r'::h[0-9a-f]{16}\b', '', symbol)


def functions(folder):
    """{symbol: {(body, relocated offsets)}} of one build."""
    out = collections.defaultdict(set)
    for path in base.objects(folder, ''):
        for name, body, rel, *_ in base.Obj(path).funcs:
            out[name].add((body, tuple((off, kind) for off, kind, *_ in rel)))
    return out


def compare_masked(body, target, rel):
    masked = {o + i for o, kind in rel for i in range(8 if kind == 1 else 4)}
    return sum(x != y for i, (x, y) in enumerate(zip(body, target)) if i not in masked)


def callees(t, funcs, fn, start):
    """Every direct call or jump whose callee is in the build: does that body equal the target's callee?"""
    out = {}
    for off, kind, sym, addend in fn[2]:
        if kind not in (2, 4) or addend != -4 or sym.name not in funcs:
            continue
        dst = start + off + 4 + int.from_bytes(t.read(start + off, 4), 'little', signed=True)
        if dst not in t.fde:
            continue
        size = t.fde[dst] - dst
        best = min((abs(len(b) - size), compare_masked(b, t.read(dst, size), r) if len(b) == size else -1, len(b)) for b, r in funcs[sym.name])
        row = {'symbol': plain(base.demangle([sym.name])[0])[:240], 'target_size': size, 'built_size': best[2],
               'fixed_differences': best[1] if best[1] >= 0 else None}
        if not (out.setdefault(hex(dst), row) == row):
            raise AssertionError(hex(dst))
    return out


def compare(out):
    t, plan = base.Target(), json.loads((HERE / 'plan.json').read_text())
    want = census.wanted()[1]
    if not (sum(len(r['starts']) for r in plan['records']) == len(want)):
        raise AssertionError()
    pool, where, windows, extra, cache = bytearray(), {}, [], {}, {}
    for rec in sorted(plan['records'], key=lambda r: min(int(a, 16) for a in r['starts'])):
        folder = Path(out) / rec['build']
        if folder not in cache:
            cache[folder] = (census.pairs(t, [folder]), functions(folder))
        found, funcs = cache[folder]
        for a in (int(x, 16) for x in rec['starts']):
            good = []
            for o, f, name in found.get(a, ()):
                counts, bad = census.operands(t, o, f, a)
                if not bad:
                    good.append((name, f, counts, o))
            if not (good and len({g[1][1] for g in good}) == 1):
                raise AssertionError(hex(a))
            name, f, counts, o = min(good, key=lambda g: g[0])
            body, target = f[1], t.read(a, len(f[1]))
            path = next(p for p in base.objects(folder, '') if f[0].encode() in p.read_bytes()
                        and any(x[0] == f[0] and x[1] == body for x in base.Obj(p).funcs))
            (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)}) if x[0] == f[0]]
            if not (raw == body):
                raise AssertionError()
            fr = frames.get(a)
            if not (fr['size'] == len(body) and U.compare(fr, frames.read, cie, cfi, lsda) == 0):
                raise AssertionError(hex(a))
            if body not in where:
                where[body] = len(pool)
                pool += body
            rel = [{'offset': x, 'type': k, 'addend': d} for x, k, _, d in f[2]]
            r = census.byte_progress.compare(body, target, rel)
            if not (r['relocation_qualified']):
                raise AssertionError()
            windows.append({'start': a, 'end': t.fde[a], 'component': rec['component'], 'record': rec['type'], 'build': rec['build'],
                            'symbol': plain(name)[:400], 'offset': where[body], 'body_sha256': sha(body), 'target_body_sha256': sha(target),
                            'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())), 'relocations': rel})
            extra[hex(a)] = {'cie': cie.hex(), 'cfi': cfi.hex(), 'lsda': None if lsda is None else lsda.hex(), 'callees': callees(t, funcs, f, a)}
    order = sorted(windows, key=lambda w: w['start'])
    return {'target_sha256': base.SHA, 'windows_total': len(order), 'bytes_total': sum(w['end'] - w['start'] for w in order),
            'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in order), 'unique_bodies': len(where), 'windows': order,
            'frames': dict(sorted(extra.items()))}, bytes(pool)


def check(doc, pool):
    census.verify()
    t = base.Target()
    if not ([w['start'] for w in doc['windows']] == sorted(census.wanted()[1])):
        raise AssertionError()
    for w in doc['windows']:
        a, e = w['start'], w['end']
        x, fr = doc['frames'][hex(a)], frames.get(a)
        cie, cfi, lsda = (None if x[k] is None else bytes.fromhex(x[k]) for k in ('cie', 'cfi', 'lsda'))
        if not (fr['size'] == e - a and U.compare(fr, frames.read, cie, cfi, lsda) == 0):
            raise AssertionError()
        if lsda:                               # corruption control for the unwind comparison
            try:
                U.compare(fr, frames.read, cie, cfi, lsda[:-1] + bytes([lsda[-1] ^ 1]))
            except Exception:
                pass
            else:
                raise AssertionError('LSDA not compared')
        print(hex(a), hex(e), w['record'], w['build'], 'size', e - a, 'raw', w['raw_equal_bytes'], 'relocated fields', len(w['relocations']),
              'FDE', hex(fr['fde']), 'LSDA', hex(fr['lsda']) if fr['lsda'] else None, w['operands'])
        for dst, c in sorted(x['callees'].items()):
            if not (t.fde[int(dst, 16)] - int(dst, 16) == c['target_size']):
                raise AssertionError()
            if c['fixed_differences'] != 0:
                print('  callee', dst, c['target_size'], 'built', c['built_size'], 'fixed differences', c['fixed_differences'], c['symbol'][:110])
    by = {w['start']: w for w in doc['windows']}
    # Both readers call the registered EvmBytes visitor of their error type directly, at the same four places as the build.
    # That packet matches the MessagePack visitor (1,760 bytes) at four units; at the eight used here it is 1,737 bytes.
    for a, visitor, built in ((0x3a14ee0, '0x3b54430', 1737), (0x399b640, '0x3b54b10', 1444)):
        c = doc['frames'][hex(a)]['callees'][visitor]
        if not ('EvmBytes' in c['symbol'] and c['built_size'] == built):
            raise AssertionError()
        sites = [r['offset'] for r in by[a]['relocations'] if r['type'] in (2, 4)
                 and a + r['offset'] + 4 + int.from_bytes(t.read(a + r['offset'], 4), 'little', signed=True) == int(visitor, 16)]
        if not (len(sites) == 4):
            raise AssertionError()
        body = bytearray(pool[by[a]['offset']:][:by[a]['end'] - a])
        rel = [(r['offset'], r['type']) for r in by[a]['relocations']]
        if not (compare_masked(body, t.read(a, len(body)), rel) == 0):
            raise AssertionError()
        body[sites[0] - 1] ^= 1                                               # corruption control: one opcode byte
        if not (compare_masked(body, t.read(a, len(body)), rel) == 1):
            raise AssertionError()
    print(len(by), 'functions', doc['bytes_total'], 'bytes', doc['unique_bodies'], 'bodies')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build')
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    a = p.parse_args()
    js, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if a.build:
        doc, pool = compare(a.build)
        text = json.dumps(doc, separators=(',', ':')) + '\n'
        if a.write:
            js.write_text(text)
            binary.write_bytes(pool)
        else:
            if not (text == js.read_text() and pool == binary.read_bytes()):
                raise AssertionError()
            print('fresh build equals the stored bodies')
    check(json.loads(js.read_text()), binary.read_bytes())
    if a.register:
        census.register()
