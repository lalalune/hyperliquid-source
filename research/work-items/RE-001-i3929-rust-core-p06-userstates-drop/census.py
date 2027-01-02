"""Compare drop_in_place::<UserStates> and drop_in_place::<Oracle> rebuilt by build.py with their #115 copies.

census.py --write OBJDIR      compare, write bodies.bin and census.json
census.py --verify [OBJDIR]   recheck the saved packet against #115 (and against fresh objects when given)
census.py --probe OBJDIR      report the compiled drop sizes and matches without writing anything
census.py --register          write this packet's byte-window shard and pin the evidence digests

The object reader, the target reader, the equal-length candidate search and the operand check come from
RE-008-alt-state-type-decoders/census.py.
"""
import hashlib, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
spec = importlib.util.spec_from_file_location('re008_census', ROOT / 'research/work-items/RE-008-alt-state-type-decoders/census.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
bp = c.byte_progress
SHARD = 'research/byte-windows/dep-rust-core-p06-userstates-drop.json'
US = 'core::ptr::drop_in_place::<alt_state_decode::trackers::UserStates>'
OR = 'core::ptr::drop_in_place::<alt_state_decode::oracle_hip3::Oracle>'
TYPES = dict()
TYPES[US] = ('UserStates', 'clearinghouse user_to_state, users_with_positions, asset_to_oi_szi, open_order_tracker, ar')
TYPES[OR] = ('Oracle', 'oracle pxs2, err_dur_guard, ror, msoe, lmpe, psro, pmpo, pmep, mpcg')
TARGETS = dict()
for _a in (0x302cd20, 0x38fac80, 0x3d92660, 0x3f3f930, 0x44e28e0):
    TARGETS[_a] = US
for _a in (0x302c6a0, 0x38fa700, 0x3f3f360):
    TARGETS[_a] = OR


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load():
    return json.loads((HERE / 'census.json').read_text()), (HERE / 'bodies.bin').read_bytes()


def found(t, objdir):
    out = {}
    for a, rows in c.candidates(t, objdir, dict.fromkeys(TARGETS)).items():
        for obj, fn, r in rows:
            counts, bad, _ = c.operands(t, obj, fn, a)
            if c.base.demangle([fn[0]])[0] == TARGETS[a] and not bad:
                out.setdefault(a, (fn, r, counts))
    return out


def probe(objdir):
    t = c.base.Target()
    hits = found(t, objdir)
    for sym, (name, _) in TYPES.items():
        sizes = sorted(set(len(fn[1]) for p in c.objects(objdir) for fn in c.base.Obj(p).funcs if c.base.demangle([fn[0]])[0] == sym))
        want = [a for a in TARGETS if TARGETS[a] == sym]
        print(name, 'compiled sizes', sizes, 'target size', t.fde[want[0]] - want[0], 'matched', len([a for a in want if a in hits]), 'of', len(want))


def write(objdir):
    t = c.base.Target()
    hits, pool, recs = found(t, objdir), bytearray(), []
    for a in sorted(TARGETS):
        if a not in hits:
            print('no match', hex(a))
            continue
        fn, r, counts = hits[a]
        body = fn[1]
        off = pool.find(body)
        if off < 0:
            off = len(pool)
            pool += body
        recs.append({'id': f'node115-p06-' + TYPES[TARGETS[a]][0].lower() + f'-drop-{a:x}', 'start': a, 'end': t.fde[a], 'symbol': TARGETS[a],
                     'source_offset': off, 'source_body_sha256': sha(body), 'target_body_sha256': sha(t.read(a, len(body))),
                     'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())), 'relocations': c.rows_for(fn)})
    doc = {'target_sha256': c.base.SHA, 'windows_total': len(recs), 'bytes_total': sum(x['end'] - x['start'] for x in recs),
           'raw_equal_bytes': sum(x['raw_equal_bytes'] for x in recs), 'unique_bodies': len({x['source_body_sha256'] for x in recs}), 'records': recs}
    (HERE / 'bodies.bin').write_bytes(pool)
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1) + '\n')
    print('windows', doc['windows_total'], 'bytes', doc['bytes_total'], 'raw-equal', doc['raw_equal_bytes'], 'bodies', doc['unique_bodies'])


def verify(doc, blob, objdir=None):
    t = c.base.Target()
    for w in doc['records']:
        a, e = w['start'], w['end']
        body, target = blob[w['source_offset']:w['source_offset'] + e - a], t.read(a, e - a)
        if not (t.fde.get(a) == e and sha(body) == w['source_body_sha256'] and sha(target) == w['target_body_sha256']):
            raise AssertionError(hex(a))
        r = bp.compare(body, target, w['relocations'])
        if not (r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes']):
            raise AssertionError(hex(a))
    if not (doc['bytes_total'] == sum(w['end'] - w['start'] for w in doc['records'])):
        raise AssertionError()
    if objdir:
        hits = found(t, objdir)
        for w in doc['records']:
            if not (w['start'] in hits and sha(hits[w['start']][0][1]) == w['source_body_sha256']):
                raise AssertionError(f"fresh build does not reproduce {w['start']:#x}")
        print('rebuilt', len(doc['records']), 'windows')
    return {'windows': len(doc['records']), 'bytes': doc['bytes_total'], 'raw_equal': doc['raw_equal_bytes']}


def self_test(doc, blob):
    """Corrupt each record in one way the comparison must refuse; return the number of refusals."""
    t, n = c.base.Target(), 0
    for w in doc['records']:
        a, e = w['start'], w['end']
        body = blob[w['source_offset']:w['source_offset'] + e - a]
        masked = {x['offset'] + i for x in w['relocations'] for i in range(4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        n += not bp.compare(flipped, t.read(a, e - a), w['relocations'])['relocation_qualified']
    return n


def register():
    doc, _ = load()
    rel = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, w in enumerate(doc['records']):
        name, fields = TYPES[w['symbol']]
        rows.append({'id': w['id'], 'label': f"core::ptr::drop_in_place::<{name}> ({fields}) (0x{w['start']:x})",
                     'component': 'foundation', 'dependency': 'rust-core', 'target': 'node115', 'start': w['start'], 'end': w['end'],
                     'target_body_sha256': w['target_body_sha256'],
                     'source': {'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['source_offset'], 'length': w['end'] - w['start'], 'body_sha256': w['source_body_sha256']},
                     'source_kind': 'sysroot drop glue of a project-authored type, rustc 1.95.0 ThinLTO rebuild',
                     'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
                     'evidence': rel + '/census.json',
                     'relocations': {'path': rel + '/census.json', 'pointer': ['records', i, 'relocations']}})
    dump = lambda p, v: p.write_text(json.dumps(v, separators=(',', ':')) + '\n', encoding='utf-8')
    dump(ROOT / SHARD, {'schema_version': 1, 'windows': rows})
    index_path = ROOT / 'research/byte-windows.json'
    index = json.loads(index_path.read_text())
    index['shards'] = sorted({*index['shards'], SHARD})
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    index['evidence_sha256'] = dict(sorted(index['evidence_sha256'].items()))
    dump(index_path, index)
    print('registered', SHARD, len(rows), 'windows')


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == '--write':
        write(sys.argv[2])
    elif mode == '--probe':
        probe(sys.argv[2])
    elif mode == '--register':
        register()
    else:
        doc, blob = load()
        print(verify(doc, blob, sys.argv[2] if len(sys.argv) > 2 else None), 'self-test refusals', self_test(doc, blob))
