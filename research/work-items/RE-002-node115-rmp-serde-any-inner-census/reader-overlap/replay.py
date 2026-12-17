"""Emit the #115 reader overlap ledger and exercise detached negative controls."""
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from fde_extents import fde_extents
from rmp_reader_evidence import ARCHIVE, DECODER, REPORTS, SEEDS, TARGET, ReaderEvidence, digest

if not __debug__:
    raise RuntimeError('assertions must be enabled')
work = ROOT / 'research/work-items'
db = load_registry(ROOT)
print('Linux x86-64 #115', TARGET, 'registry', digest((ROOT / 'research/byte-windows.json').read_bytes()))
def text_extents():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert digest(image) == TARGET
    return {(r['start'], r['end']) for r in fde_extents(image)[1] if r['section'] == '.text'}


extents = text_extents()
rows, owners = [], Counter()
labels = tables = 0
for kind in ('any-inner', 'any-num', 'json-monomorph', 'opaque-containers', 'std-visitors'):
    packet = work / f'RE-002-node115-rmp-serde-{kind}-census'
    census = json.loads((packet / 'census.json').read_bytes())
    reader = ReaderEvidence(ROOT, packet, db, census['window_prefix'])
    for name in REPORTS:
        path = work / name
        raw = path.read_bytes()
        doc = json.loads(raw)
        matched = reader.repeats(path, raw, doc)
        if not matched:
            continue
        print(kind, name, len(matched), REPORTS[name])
        assert not reader.repeats(path, raw + b' ', doc)
        assert not reader.repeats(work / 'other' / path.name, raw, doc)
        assert not reader.repeats(path, raw, {**doc, 'target_sha256': '0' * 64})
        for i in sorted(matched):
            r = doc['records'][i]
            key = r['start'], r['end']
            assert key in extents
            w = reader.active[key]
            j, local = reader.mine[key]
            owners[local['id']] += 1
            if 'source' in r:
                source = doc['sources'][r['source']]
                loc = f"sources/{r['source']}+{source['source_offset']}"
                if not local['source_symbol'].startswith(source['symbol']):
                    labels += 1
                    print('DIFFERENT_LABEL', hex(key[0]), source['symbol'], local['source_symbol'])
            elif 'model' in r:
                loc = f"models/{r['model']}"
                model = doc['models'][r['model']]
                for a, b in zip(local['relocations'], model['fields']):
                    if a['addend'] == b['addend']:
                        continue
                    tables += 1
                    # The same stored instruction addend alone is insufficient.
                    wrong = dict(b, table=[b['table'][0] ^ 1, *b['table'][1:]])
                    assert not reader.model_fields(key[0], reader.read('.text', key[0], key[1] - key[0]),
                                                   [a], [wrong])
                    print('TABLE', hex(key[0]), b['offset'], a['addend'], b['addend'], len(b['table']))
            else:
                loc = f"source-code.bin+{r['source_offset']}"
            rows.append((kind, name, i, loc, j, local['id'], hex(key[0]), hex(key[1]),
                         local['source_body_sha256'], w['target_body_sha256'],
                         w['source']['body_sha256'], w['evidence']))
        # Change one fact at a time, keeping the other proofs at this extent.
        r = doc['records'][min(matched)]
        key = r['start'], r['end']
        owner = reader.active[key]
        local, source, target = reader.owner(key)
        # Peer interval changes cannot borrow a neighbouring owner's proof.
        for change in (dict(start=key[0] + 1), dict(end=key[1] - 1)):
            test_doc = {**doc, 'records': [{**r, **change}]}
            assert not reader.repeats(path, raw, test_doc)
        for change in (dict(id='another-census'), dict(target='another-node'),
                       dict(start=key[0] - 1), dict(end=key[1] + 1),
                       dict(target_body_sha256='0' * 64),
                       dict(source={**owner['source'], 'body_sha256': '0' * 64})):
            reader.active[key] = {**owner, **change}
            assert reader.owner(key) is None
        reader.active[key] = owner
        if not owner['relocations']:
            placed = reader.direct[owner['evidence']]
            prior = placed[owner['id']]
            placed[owner['id']] = {**prior, 'sha256': '0' * 64}
            assert reader.owner(key) is None
            placed[owner['id']] = prior
        if 'prior_candidate' in owner:
            reader.active[key] = {**owner, 'prior_candidate': {**owner, 'id': 'wrong'}}
            assert reader.owner(key) is None
            reader.active[key] = owner
        assert not reader.same(name, doc, r, local, bytes([source[0] ^ 1]) + source[1:], target)
        if name in (ARCHIVE, DECODER + 'comparison.json'):
            index = r['source']
            original = doc['sources'][index]
            doc['sources'][index] = {**original, 'source_offset': original['source_offset'] + 1}
            assert not reader.same(name, doc, r, local, source, target)
        elif name == SEEDS + 'linked-comparison.json':
            assert not reader.same(name, doc, {**r, 'new': True}, local, source, target)
        else:
            assert not reader.same(name, doc, {**r, 'raw_equal': r['raw_equal'] + 1},
                                   local, source, target)
        print('REJECT', kind, 'record', min(matched), 'digest path target id bounds partial placement compiler peer')
    del reader

assert (len(rows), len(owners), labels, tables) == (2846, 2319, 8, 33)
ledger = ''.join('\t'.join(map(str, row)) + '\n' for row in rows).encode()
print('reports', len(rows), 'intervals', len(owners), 'different labels', labels, 'table addends', tables)
print('ledger SHA-256', digest(ledger))
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_bytes(ledger)
