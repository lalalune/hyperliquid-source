#!/usr/bin/env python3
"""Select, register and recheck the family-A record decoders of node #115.

census.py --write OBJDIR...                    compare builds (state, second, wires) with the starts in plan.json
census.py --register                          write this packet's own registry shard
census.py --verify [--rebuild OBJDIR...]
"""
import argparse, collections, hashlib, importlib.util, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('alt_state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
byte_progress = base.byte_progress
SHARD = 'research/byte-windows/fam-a-order-decoders.json'
# A static link rewrites `mov reg, [rip+x@GOTTPOFF]` to `mov reg, imm32` (initial-exec to local-exec).
# The registry's own rule (tools/byte_progress.py, `gottpoff-ie-le`) checks those three bytes exactly,
# as RE-012-node115-tcp-write-polls/replay.py does; nothing else about the site is masked.
GOTTPOFF, IE_LE = 22, 'gottpoff-ie-le'


def relaxed(body, target, rel):
    """Byte positions of the linker's TLS rewrites, or None if a GOTTPOFF site is not exactly that rewrite."""
    out = set()
    for off, kind, *_ in rel:
        if kind == GOTTPOFF:
            r = byte_progress.relaxation_bytes(body, target, off, kind, IE_LE)
            if r is None:
                return None
            out |= r
    return out


def operands(t, o, f, a):
    """base.operand_check for every field but the GOTTPOFF ones, which are counted as `tls-relaxed`."""
    tls = [r for r in f[2] if r[1] == GOTTPOFF]
    counts, bad, _ = base.operand_check(t, o, f[:2] + ([r for r in f[2] if r[1] != GOTTPOFF],) + f[3:], a)
    if tls:
        counts['tls-relaxed'] = len(tls)
    return counts, bad
CRATES = ('fam_a_decode', 'deps_content')


def wanted():
    plan = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
    return plan, {int(a, 16): (r['type'], r['component']) for r in plan['records'] for a in r['starts']}


def names(plan, kind):
    """Symbol names accepted for a record: its own, and wrappers whose reader inlines it (plan 'also')."""
    return [kind] + next(r.get('also', []) for r in plan['records'] if r['type'] == kind)


def pairs(t, dirs):
    """{start: [(object, function, symbol)]}: equal outside relocated fields, and the symbol names the claimed record."""
    plan, want = wanted()
    sizes = {t.fde[a] - a for a in want}
    out = collections.defaultdict(list)
    for d in dirs:
        rows = []
        for p in [p for crate in CRATES for p in base.objects(d, crate)]:
            o = base.Obj(p)
            rows += [(o, f) for f in o.funcs if len(f[1]) in sizes and all(k in base.PC + base.GOT + (GOTTPOFF,) for _, k, _, _ in f[2])]
        for (o, f), name in zip(rows, base.demangle([f[0] for _, f in rows])):
            masked = {x + i for x, *_ in f[2] for i in range(4)}
            for a, (kind, _) in want.items():
                if t.fde[a] - a != len(f[1]) or not any(re.search(r'\b' + n + r'\b', name) for n in names(plan, kind)):
                    continue
                b = t.read(a, len(f[1]))
                tls = relaxed(f[1], b, f[2])
                if tls is not None and all(x == y or i in masked or i in tls for i, (x, y) in enumerate(zip(f[1], b))):
                    out[a].append((o, f, name))
    return out


def write(dirs):
    t, (plan, want) = base.Target(), wanted()
    found, pool, where, windows, missed = pairs(t, dirs), bytearray(), {}, [], collections.Counter()
    for a in sorted(want):
        kind, comp = want[a]
        good = []
        for o, f, name in found.get(a, ()):
            counts, bad = operands(t, o, f, a)
            if not bad:
                good.append((name, f, counts))
        if not good:
            missed[kind] += 1
            continue
        name, f, counts = min(good, key=lambda g: (g[0], g[1][1]))
        body, target = f[1], t.read(a, len(f[1]))
        if body not in where:
            where[body] = len(pool)
            pool += body
        rel = [{'offset': o, 'type': k, 'addend': x, **({'relaxation': IE_LE} if k == GOTTPOFF else {})} for o, k, _, x in f[2]]
        r = byte_progress.compare(body, target, rel)
        assert r['relocation_qualified']
        windows.append({'start': a, 'end': t.fde[a], 'component': comp, 'record': kind, 'symbol': name[:400], 'offset': where[body],
                        'body_sha256': hashlib.sha256(body).hexdigest(), 'target_body_sha256': hashlib.sha256(target).hexdigest(),
                        'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())), 'relocations': rel})
    (HERE / 'bodies.bin').write_bytes(pool)
    doc = {'target_sha256': base.SHA, 'windows_total': len(windows), 'bytes_total': sum(w['end'] - w['start'] for w in windows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where),
           'claimed_functions': len(want), 'claimed_bytes': sum(t.fde[a] - a for a in want), 'not_matched': dict(sorted(missed.items())), 'windows': windows}
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    report(doc)


def report(doc):
    n, b = collections.Counter(), collections.Counter()
    for w in doc['windows']:
        for key in (w['component'], w['component'] + ' ' + w['record']):
            n[key] += 1
            b[key] += w['end'] - w['start']
    for key in sorted(n):
        print(f'{key}: {n[key]} functions, {b[key]} bytes')
    print({k: v for k, v in doc.items() if k != 'windows'})


def register():
    plan, doc = wanted()[0], json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    rel, rows = HERE.relative_to(ROOT).as_posix(), []
    for i, w in enumerate(doc['windows']):
        rows.append({'id': f"{plan['prefix']}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x})", 'component': w['component'],
                     'target': 'node115', 'start': w['start'], 'end': w['end'], 'target_body_sha256': w['target_body_sha256'],
                     'source': {'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'], 'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
                     'source_kind': 'first-party clean-room rebuild',
                     'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length', 'evidence': rel + '/census.json',
                     'relocations': {'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']}})
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n', encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    index = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'] = sorted(index['shards'] + [SHARD]) if index['shards'] == sorted(index['shards']) else index['shards'] + [SHARD]
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, separators=(',', ':')) + '\n', encoding="utf-8")
    print('registered', len(rows))


def verify(dirs=None):
    t, want, doc, pool = base.Target(), wanted()[1], json.loads((HERE / 'census.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        assert t.fde.get(a) == e and a >= last and want[a] == (w['record'], w['component']), hex(a)
        last = e
        body, target = pool[w['offset']:w['offset'] + e - a], t.read(a, e - a)
        assert hashlib.sha256(body).hexdigest() == w['body_sha256'] and hashlib.sha256(target).hexdigest() == w['target_body_sha256'], hex(a)
        r = byte_progress.compare(body, target, w['relocations'])
        assert r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes'], hex(a)
        masked = {x['offset'] + i for x in w['relocations'] for i in range(4)}
        i = next(i for i in range(len(body)) if i not in masked)
        assert not byte_progress.compare(body[:i] + bytes([body[i] ^ 1]) + body[i + 1:], target, w['relocations'])['relocation_qualified'], hex(a)
        for x in w['relocations']:           # corruption control: each relaxed opcode byte must be the exact rewrite
            if x['type'] == GOTTPOFF:
                for j in range(x['offset'] - 3, x['offset']):
                    for side in (body, target):
                        bad = bytearray(side)
                        bad[j] ^= 1
                        pair = (bytes(bad), target) if side is body else (body, bytes(bad))
                        try:
                            ok = byte_progress.compare(*pair, w['relocations'])['relocation_qualified']
                        except Exception:
                            ok = False
                        assert not ok, ('relaxation not checked', hex(a), j)
    assert len(doc['windows']) == doc['windows_total'] and sum(w['end'] - w['start'] for w in doc['windows']) == doc['bytes_total']
    if dirs:
        fresh = pairs(t, dirs)
        for w in doc['windows']:
            assert any(hashlib.sha256(f[1]).hexdigest() == w['body_sha256'] for _, f, _ in fresh.get(w['start'], ())), 'not reproduced ' + hex(w['start'])
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', nargs='+')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', nargs='+')
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        verify(a.rebuild)
