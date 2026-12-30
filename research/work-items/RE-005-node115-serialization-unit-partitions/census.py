#!/usr/bin/env python3
"""Compare the selected functions of the builds in builds.tsv with node #115.

census.py --write OUT      select the rows of windows.tsv from fresh objects, write bodies.bin and census.json
census.py --verify [OUT]   recheck the saved bodies (and, with OUT, that fresh objects still give them)
census.py --register       write this packet's registry shard
"""
import csv, hashlib, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('alt_state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
SHARD = 'research/byte-windows/serialization-unit-partitions.json'
PREFIX = 'node115-serialization-units-'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def table(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def destination(t, start, r):
    """(address the field reaches, resolved GOT entry or None)"""
    x = start + r['offset']
    at = x + struct.unpack('<i', t.read(x, 4))[0] - r['addend']
    return at, t.rel.get(at) if r['type'] in base.GOT else None


def edges(t, start, rel):
    return [destination(t, start, r)[0] for r in rel]


def fits(t, a, e, body, rel):
    return t.fde.get(a) == e and base.byte_progress.compare(body, t.read(a, e - a), rel)['relocation_qualified'] \
        if len(body) == e - a else False


def select(t, out):
    crates = {r['build']: r['crate'] for r in table('builds.tsv')}
    objs = {}
    for w in table('windows.tsv'):
        b, a = w['build'], int(w['start'], 16)
        if b not in objs:
            objs[b] = [base.Obj(p) for p in base.objects(Path(out) / b, crates[b])]
            assert objs[b], 'no objects for ' + b
        n, found = t.fde[a] - a, []
        for o in objs[b]:
            for fn in o.funcs:
                if len(fn[1]) != n or any(k not in base.PC + base.GOT for _, k, _, _ in fn[2]):
                    continue
                rel = [{k: v for k, v in r.items() if k != 'symbol'} for r in base.rows_for(fn)]
                if fits(t, a, a + n, fn[1], rel):
                    found.append((o, fn, rel))
        yield w, a, a + n, found


def write(out):
    t, pool, where, rows, names = base.Target(), bytearray(), {}, [], {}
    for w, a, e, found in select(t, out):
        good = []
        for o, fn, rel in found:
            counts, bad, _ = base.operand_check(t, o, fn, a)
            name = base.demangle([fn[0]])[0]
            if not bad and w['record'] in name:
                good.append((name, fn, rel, counts))
        assert good, f'{a:#x}: no body passes'
        name, fn, rel, counts = min(good, key=lambda g: g[0])
        body, target = fn[1], t.read(a, e - a)
        # One symbol of the build must keep one destination within the function.
        bind = {}
        for (_, k, s, add), r in zip(fn[2], rel):
            if s.name and not s.name.startswith('.L') and k in (4, 9, 41, 42):
                d = destination(t, a, r)
                assert bind.setdefault(s.name, d) == d, (hex(a), s.name)
        if body not in where:
            where[body] = len(pool)
            pool += body
        raw = base.byte_progress.compare(body, target, rel)['raw_equal_bytes']
        rows.append({'start': a, 'end': e, 'component': w['component'], 'dependency': w['dependency'] or None,
                     'build': w['build'], 'symbol': name[:400], 'offset': where[body], 'body_sha256': sha(body),
                     'target_body_sha256': sha(target), 'raw_equal_bytes': raw, 'operands': dict(sorted(counts.items())),
                     'edges': edges(t, a, rel), 'relocations': rel})
        print(hex(a), e - a, raw, len(rel), w['build'], name[:150])
    rows.sort(key=lambda r: r['start'])
    doc = {'target_sha256': base.SHA, 'windows_total': len(rows), 'bytes_total': sum(r['end'] - r['start'] for r in rows),
           'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in rows), 'unique_bodies': len(where), 'windows': rows}
    (HERE / 'bodies.bin').write_bytes(pool)
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")


def verify(out=None):
    t, doc, pool = base.Target(), json.loads((HERE / 'census.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()
    assert [r['start'] for r in doc['windows']] == sorted(int(w['start'], 16) for w in table('windows.tsv'))
    for r in doc['windows']:
        a, e, rel = r['start'], r['end'], r['relocations']
        body, target = pool[r['offset']:r['offset'] + e - a], t.read(a, e - a)
        assert sha(body) == r['body_sha256'] and sha(target) == r['target_body_sha256'], hex(a)
        assert fits(t, a, e, body, rel) and edges(t, a, rel) == r['edges'], hex(a)
        assert base.byte_progress.compare(body, target, rel)['raw_equal_bytes'] == r['raw_equal_bytes'], hex(a)
        # Controls: short and long extents, a neighbouring start and one flipped unmasked byte at each end.
        assert not fits(t, a, e - 1, body[:-1], rel) and not fits(t, a, e + 1, body + b'\xcc', rel), hex(a)
        assert not fits(t, a + 1, e, body[1:], rel), hex(a)
        masked = {x['offset'] + i for x in rel for i in range(4)}
        free = [i for i in range(len(body)) if i not in masked]
        for i in (free[0], free[len(free) // 2], free[-1]):
            assert not fits(t, a, e, body[:i] + bytes([body[i] ^ 1]) + body[i + 1:], rel), hex(a)
    if out:
        want = {r['start']: r['body_sha256'] for r in doc['windows']}
        for w, a, e, found in select(t, out):
            assert any(sha(fn[1]) == want[a] and not base.operand_check(t, o, fn, a)[1] for o, fn, _ in found), hex(a)
    print(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes {doc['raw_equal_bytes']} raw-equal"
          + (' rebuilt' if out else ''))
    return doc


def register():
    doc, rel = json.loads((HERE / 'census.json').read_text(encoding="utf-8")), HERE.relative_to(ROOT).as_posix()
    path = ROOT / 'research/byte-windows.json'
    index, rows = json.loads(path.read_text(encoding="utf-8")), []
    for i, r in enumerate(doc['windows']):
        row = {'id': f"{PREFIX}{r['start']:x}", 'label': f"{r['symbol'][:180]} ({r['start']:#x})", 'component': r['component']}
        if r['dependency']:
            row['dependency'] = r['dependency']
        row.update(target='node115', start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source={'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': r['offset'],
                           'length': r['end'] - r['start'], 'body_sha256': r['body_sha256']},
                   source_kind='sysroot and published-crate rebuild' if r['dependency'] else 'first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
                   evidence=rel + '/census.json',
                   relocations={'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']})
        rows.append(row)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n', encoding="utf-8")
    if SHARD not in index['shards']:
        s = index['shards']
        index['shards'] = sorted(s + [SHARD]) if s == sorted(s) else s + [SHARD]
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    path.write_text(json.dumps(index, separators=(',', ':')) + '\n', encoding="utf-8")
    print('registered', len(rows))


if __name__ == '__main__':
    {'--write': write, '--verify': verify, '--register': register}[sys.argv[1]](*sys.argv[2:])
