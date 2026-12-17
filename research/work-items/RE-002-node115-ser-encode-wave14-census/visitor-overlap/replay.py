"""Emit the full #115 repeated-record ledger and run detached mutation controls."""
from collections import Counter
import json
from pathlib import Path
import sys

from visitor_evidence import ReaderEvidence, VisitorEvidence, TARGET, digest
from rmp_reader_evidence import REPORTS
from byte_progress import load_registry
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError('assertions must be enabled')
root = Path(__file__).resolve().parents[4]
work = root / 'research/work-items'
db = load_registry(root)
print('Linux x86-64 #115', TARGET, 'registry', digest((root / 'research/byte-windows.json').read_bytes()))


def text_extents():
    image = (root / 'artifacts/node/115/hl-node').read_bytes()
    assert digest(image) == TARGET
    return {(r['start'], r['end']) for r in fde_extents(image)[1] if r['section'] == '.text'}


def reject(reader, path, raw, doc, index):
    """Run once per pair of census and peer, without rewriting evidence."""
    assert not reader.repeats(path, raw + b' ', doc)
    assert not reader.repeats(path.with_name('other.json'), raw, doc)
    assert not reader.repeats(path, raw, {**doc, 'target_sha256': '0' * 64})
    r = doc['records'][index]
    key = r['start'], r['end']
    for change in (dict(start=key[0] + 1), dict(end=key[1] - 1)):
        assert not reader.repeats(path, raw, {**doc, 'records': [{**r, **change}]})
    live = reader.active[key]
    for change in (dict(id='other-owner'), dict(target='wrong-node'), dict(start=key[0] - 1),
                   dict(end=key[1] + 1), dict(target_body_sha256='0' * 64),
                   dict(source={**live['source'], 'body_sha256': '0' * 64})):
        reader.active[key] = {**live, **change}
        assert reader.owner(key) is None
    reader.active[key] = live
    local, source, target = reader.owner(key)
    name = path.parent.name + '/' + path.name
    assert not reader.same(name, doc, r, local, bytes([source[0] ^ 1]) + source[1:], target)
    if 'model' in r:
        model = doc['models'][r['model']]
        field = model['fields'][0]
        bad = dict(field, offset=field['offset'] + 1)
        altered = dict(model, fields=[bad, *model['fields'][1:]])
        assert not reader.same(name, {'models': [altered]}, dict(r, model=0), local, source, target)
        assert not reader.same(name, doc, dict(r, raw_equal=r['raw_equal'] + 1), local, source, target)
    else:
        src = doc['sources'][r['source']]
        for change in (dict(source_body_sha256='0' * 64), dict(source_offset=src['source_offset'] + 1)):
            bad = {'sources': [{**src, **change}]}
            assert not reader.same(name, bad, dict(r, source=0), local, source, target)
    print('REJECT record', index, 'report path node start partial owner target bounds hashes body fields/counts')


extents = text_extents()
ledger, ids, seen = [], set(), set()
counts, placements = Counter(), Counter()
pairs = 0
for kind in ('ser-encode-wave14', 'serde-core-visitor-defaults', 'serde-core-visitor-layouts'):
    packet = work / f'RE-002-node115-{kind}-census'
    census = json.loads((packet / 'census.json').read_bytes())
    visitor = 'records' in census
    reader = (VisitorEvidence if visitor else ReaderEvidence)(root, packet, db, census['window_prefix'])
    local = census['records' if visitor else 'windows']
    assert set(reader.active) == {(r['start'], r['end']) for r in local}
    print(kind, 'registered', len(reader.active))
    for name in REPORTS:
        if visitor and not name.endswith('/records.json'):
            continue
        path = work / name
        raw = path.read_bytes()
        doc = json.loads(raw)
        matched = reader.repeats(path, raw, doc)
        if not matched:
            continue
        if 'models' in doc:
            model_bytes = b''.join(bytes.fromhex(m['body']) for m in doc['models'])
            assert reader.pinned(str(path.with_name('bodies.bin').relative_to(root))) == model_bytes
        print(kind, name, len(matched), digest(raw))
        pairs += 1
        for j in sorted(matched):
            r = doc['records'][j]
            key = r['start'], r['end']
            assert key in extents
            live = reader.active[key]
            i, own = reader.mine[key]
            if 'model' in r:
                loc = f"models/{r['model']}"
                counts[r['own']] += 1
            else:
                src = doc['sources'][r['source']]
                assert own['source_symbol'].startswith(src['symbol'])
                loc = f"sources/{r['source']}+{src['source_offset']}"
                counts['decoder'] += 1
            proof = live['evidence']
            if live['id'] not in ids:
                placements[proof] += 1
                ids.add(live['id'])
            if visitor and proof not in seen:
                seen.add(proof)
                rows = reader.direct[proof]
                lookup = key[0] if proof.endswith('.tsv') else live['id']
                placed = rows[lookup]
                field = 'offset' if 'offset' in placed else 'source_offset'
                rows[lookup] = dict(placed, **{field: int(placed[field]) + 1})
                assert reader.owner(key) is None
                if proof.endswith('.tsv'):
                    archive = reader.pinned(live['source']['path'])
                    rejected = 0
                    for start, prediction in rows.items():
                        missed = int(prediction['unequal_bytes'])
                        if not missed:
                            continue
                        off, n = int(prediction['offset']), int(prediction['length'])
                        body = archive[off:off+n]
                        target = reader.read('.text', start, n)
                        assert len(body) == n and (start, start+n) in extents
                        assert sum(x != y for x, y in zip(body, target)) == missed
                        rejected += 1
                    assert rejected == (26 if 'visitor-runs' in proof else 143)
                    print('historical unequal rows', proof, rejected)
                    rows[lookup] = dict(placed, unequal_bytes='1')
                    assert reader.owner(key) is None
                rows[lookup] = placed
                prior = live['prior_candidate']
                if 'path' in prior:
                    prior = reader.record(prior)
                reader.active[key] = dict(live, prior_candidate=dict(prior, id='other-owner'))
                assert reader.owner(key) is None
                reader.active[key] = live
                assert reader.owner(key)
                print('REJECT placement offset and prior owner', proof)
            ledger.append((kind, name, j, loc, r.get('own', '-'), i, live['id'], hex(key[0]), hex(key[1]),
                           own['source_body_sha256'], live['target_body_sha256'],
                           live['source']['body_sha256'], proof))
        reject(reader, path, raw, doc, min(matched))
    del reader

assert (len(ledger), len(ids), pairs) == (6843, 4988, 11)
assert counts == {True: 4794, False: 1936, 'decoder': 113}
for path, count in sorted(placements.items()):
    print('placement', count, path)
data = ''.join('\t'.join(map(str, row)) + '\n' for row in ledger).encode()
print('rows', len(ledger), 'distinct FDEs', len(ids), 'groups', pairs, 'visitor placements', len(seen))
print('model flags and decoder rows', dict(counts))
print('ledger SHA-256', digest(data))
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_bytes(data)
