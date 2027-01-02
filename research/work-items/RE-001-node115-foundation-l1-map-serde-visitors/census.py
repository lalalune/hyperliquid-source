#!/usr/bin/env python3
"""Compare compiled L1Map<K, V> serde visitors with complete #115 functions.

census.py --write OBJDIR               compare fresh post-ThinLTO objects, write bodies.bin and census.json
census.py --register                   put the saved windows in the registry shard
census.py --verify [--rebuild OBJDIR]  recheck the saved packet, optionally against fresh objects

The object reader, operand check, registration and replay are those of RE-008-alt-state-decoders/census.py.
"""
import argparse, collections, glob, hashlib, importlib.util, json, re, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1_map_serde_base', HERE.parent / 'RE-008-alt-state-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE
VISITOR = re.compile(r'^<<state_map(?:_b)?::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::'
                     r'Rows<(.*)> as serde_core::de::Visitor>::(visit_map|visit_seq)::<(.*)>$')


def objects(objdir, crate):
    """Post-ThinLTO objects of the driver crate and of its second, third and fourth copies (crate name + '_b', '_c', '_d')."""
    return [Path(p) for c in (crate, crate + '_b', crate + '_c', crate + '_d') for p in sorted(glob.glob(f'{objdir}/*.{c}-*.rcgu.o.rcgu.o'))]


base.objects = objects


def callees(t, obj, fn, start):
    """(compiled symbol, target address) of every direct or GOT call operand that names a function."""
    for off, kind, sym, addend in fn[2]:
        dest = start + off + 4 + struct.unpack('<i', t.read(start + off, 4))[0]
        if kind in base.GOT:
            dest = t.rel.get(dest - 4 - addend)
        if sym['st_info']['type'] in ('STT_FUNC', 'STT_NOTYPE') and sym.name and dest in t.fde:
            yield sym.name, dest


def bodies(objdir, crate):
    out = {}
    for p in objects(objdir, crate):
        for fn in base.Obj(p).funcs:
            out[fn[0]] = fn
    return out


def same_body(t, fn, start):
    if t.fde[start] - start != len(fn[1]):
        return False
    masked = {o + i for o, *_ in fn[2] for i in range(4)}
    b = t.read(start, len(fn[1]))
    return all(x == y or i in masked for i, (x, y) in enumerate(zip(fn[1], b)))


def write(objdir):
    t = base.Target()
    plan = json.loads((HERE / 'plan.json').read_text())
    hit, found, index = base.occupied(), base.candidates(t, objdir, plan['crate']), bodies(objdir, plan['crate'])
    symbols = sorted({f[0] for l in found.values() for _, f in l})
    names = dict(zip(symbols, base.demangle(symbols)))
    skipped, windows, pool, where = collections.Counter(), [], bytearray(), {}
    for a in sorted(found):
        rows = []
        for obj, fn in found[a]:
            m = VISITOR.match(names[fn[0]])
            if not m:
                continue
            counts, bad, _ = base.operand_check(t, obj, fn, a)
            if bad:
                skipped['operand mismatch'] += 1
                continue
            seen = {n: same_body(t, index[n], d) for n, d in callees(t, obj, fn, a) if n in index}
            rows.append((-sum(seen.values()), m[1], fn, counts, len(seen), m))
        if not rows:
            continue
        if hit(a, t.fde[a]):
            skipped['already registered'] += 1
            continue
        rows.sort(key=lambda r: r[:2])
        good, types, fn, counts, known, m = rows[0]
        body, target = fn[1], t.read(a, len(fn[1]))
        r = base.byte_progress.compare(body, target, base.rows_for(fn))
        if not (r['relocation_qualified']):
            raise AssertionError()
        if body not in where:
            where[body] = len(pool)
            pool += body
        windows.append({'start': a, 'end': t.fde[a], 'component': 'foundation', 'dependency': None,
                        'symbol': f'L1Map<{types}> {m[2]}::<{m[3]}>'.replace('alt_state_decode::', ''),
                        'same_code_types': sorted({x[1].replace('alt_state_decode::', '') for x in rows} - {types.replace('alt_state_decode::', '')}),
                        'callee_bodies': {'compared': known, 'equal': -good},
                        'offset': where[body], 'body_sha256': hashlib.sha256(body).hexdigest(),
                        'target_body_sha256': hashlib.sha256(target).hexdigest(),
                        'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
                        'relocations': [{k: v for k, v in x.items() if k != 'symbol'} for x in base.rows_for(fn)]})
    (HERE / 'bodies.bin').write_bytes(pool)
    doc = {'target_sha256': base.SHA, 'crate': plan['crate'], 'windows_total': len(windows),
           'bytes_total': sum(w['end'] - w['start'] for w in windows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where),
           'several_types_fit': sum(bool(w['same_code_types']) for w in windows),
           'callee_bodies_compared': sum(w['callee_bodies']['compared'] for w in windows),
           'callee_bodies_equal': sum(w['callee_bodies']['equal'] for w in windows),
           'not_selected': dict(skipped), 'windows': windows}
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    print({k: v for k, v in doc.items() if k != 'windows'})


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal',
              'against fresh objects' if a.rebuild else 'from the saved bodies')
