"""RE-002 #3929. Replay owner and peer proofs, preserving rejected trials."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from dependency_peer_reports import (CURRENT, DECODER, OLD, OVERRIDE, PEERS, TARGET,
                                     WAVE13, WAVE19, ZFORKS, PeerReports, digest)
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError('enable assertions')
work = ROOT / 'research/work-items'
db = load_registry(ROOT)
print('Linux x86-64 node #115', TARGET, 'registry', digest((ROOT / 'research/byte-windows.json').read_bytes()))


def text_fdes():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert digest(image) == TARGET
    return {(r['start'], r['end']): r['fde'] for r in fde_extents(image)[1] if r['section'] == '.text'}


def reject(reader, path, doc, raw, index):
    """Change one fact at a time on detached copies of an authentic record."""
    name = str(path.relative_to(work))
    row = doc['records'][index]
    key = row['start'], row['end']
    assert not reader.repeats(path, raw+b' ', doc)
    assert not reader.repeats(path.with_name('other.json'), raw, doc)
    assert not reader.repeats(path, raw, dict(doc, target_sha256='0'*64))
    for change in (dict(start=key[0] + 1), dict(end=key[1] - 1)):
        assert not reader.repeats(path, raw, dict(doc, records=[{**row, **change}]))
    ref = str(path.relative_to(ROOT))
    pin = reader.pins[ref]
    reader.pins[ref] = '0'*64
    assert not reader.repeats(path, raw, doc)
    reader.pins[ref] = pin
    live = reader.active[key]
    for change in (dict(id='foreign'), dict(start=key[0] - 1), dict(end=key[1] + 1),
                   dict(target='other'), dict(target_body_sha256='0'*64),
                   dict(source=dict(live['source'], body_sha256='0'*64))):
        reader.active[key] = {**live, **change}
        assert reader.owner(key) is None
    reader.active[key] = live
    own, body, target = reader.owner(key)
    outside = set(range(len(body)))
    for field in own['relocations']:
        outside.difference_update(range(field['offset'], field['offset'] + field['width']))
    bad = bytearray(body)
    bad[min(outside)] ^= 1
    assert not compare(bad, target, own['relocations'])['relocation_qualified']
    if name == DECODER:
        src = doc['sources'][row['source']]
        bad = dict(doc, sources=[dict(src, source_offset=src['source_offset']+1)])
        changed = dict(row, source=0)
    elif name == OVERRIDE:
        bad, changed = doc, dict(row, source_offset=0)
    elif name in (OLD, CURRENT):
        bad, changed = doc, dict(row, unlinked_sha256='0'*64)
    else:
        model = doc['models'][row['model']]
        first, *rest = model['fields']
        bad = dict(doc, models=[dict(model, fields=[dict(first, addend=0), *rest])])
        changed = dict(row, model=0)
    mutated = list(doc['records'])
    mutated[index] = changed
    assert not reader.same_row(name, dict(bad, records=mutated), index, live, own, body, target)
    print('REJECT 14 controls', name, 'record', index)


def trial(reader, ref, row, key, target):
    """The earlier rejected trial and the partial placement differ from the target."""
    doc = reader.record(dict(path=ref, pointer=[]))
    folder = (ROOT / ref).parent
    raw = (folder / 'rejected.bin').read_bytes()
    assert digest(raw) == doc['rejected_sha256']
    off = row['rejected_offset']
    attempt = raw[off:off+len(target)]
    assert digest(attempt) == row['trial_sha256']
    diff = compare(attempt, target, [])['raw_difference_offsets']
    assert diff and diff == row['trial_difference_offsets']
    assert row['fde'] == fdes[key] and row['raw_difference_offsets']
    print('TRIAL', hex(key[0]), 'unresolved offsets', diff, 'partial', row['raw_difference_offsets'])


fdes = text_fdes()
rows, owners, partials = [], set(), set()
for prefix, packet, size in (
        (WAVE13, 'wave13-monomorph-census', 187),
        (WAVE19, 'unmined-crates-wave19-census', 31),
        (ZFORKS, 'zforks-wave3-byte-matches', 204)):
    reader = PeerReports(ROOT, work / ('RE-002-node115-' + packet), db, prefix)
    assert len(reader.active) == size
    print(packet, 'active', size)
    for name, pin in PEERS[prefix].items():
        path = work / name
        raw = path.read_bytes()
        doc = json.loads(raw)
        matched = reader.repeats(path, raw, doc)
        print(name, pin, 'matches', len(matched))
        if 'models' in doc:
            pack = path.with_name('bodies.bin')
            assert reader.pinned(str(pack.relative_to(ROOT))) == b''.join(
                bytes.fromhex(m['body']) for m in doc['models'])
        for i in sorted(matched):
            r = doc['records'][i]
            key = r['start'], r['end']
            live = reader.active[key]
            j, own = reader.mine[key]
            original, body, target = reader.owner(key)
            assert own == original and own['target_body_sha256'] == digest(target)
            assert r.get('fde', fdes[key]) == fdes[key]
            assert reader.same_row(name, doc, i, live, own, body, target)
            if name == DECODER:
                src = doc['sources'][r['source']]
                locator = f"sources/{r['source']}+{src['source_offset']}"
            elif name == OVERRIDE:
                locator = 'compiler.json/241'
            elif 'model' in r:
                locator = f"models/{r['model']}"
            else:
                locator = f"placed.bin+{r['source_offset']}"
            ref = live['evidence']
            if key not in owners and 'prior_candidate' in live:
                if name == OLD:
                    trial(reader, str(path.relative_to(ROOT)), r, key, target)
                else:
                    row = reader.record(dict(path=ref, pointer=live['relocations']['pointer'][:-1]))
                    trial(reader, ref, row, key, target)
                partials.add(key)
                prior = live['prior_candidate']
                reader.active[key] = dict(live, prior_candidate=dict(prior, id='foreign'))
                assert reader.owner(key) is None
                reader.active[key] = dict(live, prior_candidate=dict(prior, target_body_sha256='0'*64))
                assert reader.owner(key) is None
                reader.active[key] = live
            owners.add(key)
            print('EXACT', hex(fdes[key]), hex(key[0]), hex(key[1]), 'index', i, locator, 'census', j, live['id'])
            rows.append((name, i, locator, j, live['id'], hex(key[0]), hex(key[1]), hex(fdes[key]),
                         digest(body), digest(target), live['source']['body_sha256'], ref))
        reject(reader, path, doc, raw, min(matched))
    del reader
assert (len(rows), len(owners), len(partials)) == (31, 25, 19)
data = ''.join('\t'.join(map(str,r)) + '\n' for r in rows).encode()
print('rows', len(rows), 'distinct FDEs', len(owners), 'failed trials', len(partials))
print('ledger SHA-256', digest(data))
assert digest(data) == '574d1eb6c11ce582ea8e2482841e2898ec3a4a6b2022d14d1b4995cf9439f9e2'
if len(sys.argv) == 2:
    Path(sys.argv[1]).write_bytes(data)
