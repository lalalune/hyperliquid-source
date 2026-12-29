"""Compare the BookFlags key `b` field writer (0x37bb4f0) and its caller (0x3699a90, check only) with node #115.

Evidence only: 0x37bb4f0 is registered by RE-009-i3923-abci-book-flags-b-37bb4f0; do not run --register.

  python3 compare.py                      verify the stored result against #115
  python3 compare.py --build DIR --write  extract the bodies from `sh build.sh DIR`
  python3 compare.py --register           write the registry shard (replacing the copy entries named in plan.json)
"""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = ROOT / 'research/byte-windows/exchange-3919-dec24.json'
SPEC = importlib.util.spec_from_file_location(
    're010', ROOT / 'research/work-items/RE-010-alt-action-deserializers/rebuild.py')
RE010 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RE010)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
PLAN = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))
PREFIX = 'node115-exchange-bookflags-b-'


def digest(data):
    return sha256(data).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def image():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == TARGET, 'target digest')
    return RE010.Image(data)


def masked(length, relocations):
    out = set()
    for r in relocations:
        require(0 <= r['offset'] and r['offset'] + r['width'] <= length, 'relocation outside body')
        out.update(range(r['offset'], r['offset'] + r['width']))
    return out


def compare(target, body, relocations):
    require(len(target) == len(body), 'length')
    mask = masked(len(body), relocations)
    for i in mask:
        require(body[i] == 0, 'unplaced relocation field is not zero')
    differ = [i for i in range(len(body)) if i not in mask and body[i] != target[i]]
    return dict(raw_equal_bytes=sum(target[i] == body[i] for i in range(len(body))),
                masked_bytes=len(mask), differing_offsets=differ)


def constants(img, start, relocations):
    """Each relocation to read-only bytes in the build, checked against the bytes the #115 operand addresses."""
    out = []
    for r in relocations:
        if r['referent'][0] == 'bytes':
            out.append(dict(offset=r['offset'], bytes=r['referent'][1],
                            equal=bool(RE010.refers(img, start, r['offset'], tuple(r['referent'])))))
    return out


def extract(build, img):
    want = {int(r['start'], 16): r for r in PLAN['windows']}
    found = {a: set() for a in want}
    for path in sorted(Path(build).rglob('*.rcgu.o')):
        if path.read_bytes()[:4] != bytes.fromhex('7f454c46'):
            continue
        for name, body, fields in RE010.read_object(path)[0]:
            for a, row in want.items():
                if all(p in name for p in row['symbol_parts']) and len(body) == len(img.body(a)):
                    rels = [dict(f, referent=list(w) if w[0] == 'bytes' else [w[0], w[1] if w[0] == 'symbol' else None])
                            for f, w in fields]
                    found[a].add((bytes(body), json.dumps(rels, sort_keys=True), name))
    return found


def totals_of(records):
    return dict(windows=len(records), bytes=sum(r['end'] - r['start'] for r in records),
                raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
                equal_outside_relocations=sum(r['end'] - r['start'] - r['masked_bytes'] - len(r['differing_offsets'])
                                              for r in records),
                constants_equal=sum(c['equal'] for r in records for c in r['constants']))


def measure(img, doc, blob):
    require(doc['target_sha256'] == TARGET, 'target')
    require(doc['bodies_sha256'] == digest(blob), 'bodies digest')
    for r in doc['records']:
        require(r['start'] in img.ends, 'no FDE starts at the window start')
        target = img.body(r['start'])
        require(len(target) == r['end'] - r['start'], 'target extent is not one complete FDE')
        require(digest(target) == r['target_body_sha256'], 'target body')
        body = blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]
        require(digest(body) == r['source_body_sha256'], 'source body')
        got = compare(target, body, r['relocations'])
        for k in ('raw_equal_bytes', 'masked_bytes', 'differing_offsets'):
            require(got[k] == r[k], k)
        require(constants(img, r['start'], r['relocations']) == r['constants'], 'constants')
    totals = totals_of(doc['records'])
    require(totals == doc['totals'], 'totals')
    return totals


def plain(name):
    # Crate hashes and ThinLTO promotion suffixes depend on the scratch build path, not on the code.
    return re.sub(r'\.llvm\.[0-9]+$', '', re.sub(r'Cs[0-9A-Za-z]+_(?=[0-9])', 'Cs_', name))


def build_doc(img, build):
    found, blob, records = extract(build, img), bytearray(), []
    for row in PLAN['windows']:
        start = int(row['start'], 16)
        target = img.body(start)
        scored = sorted(((compare(target, b, json.loads(r))['raw_equal_bytes'] + len(masked(len(b), json.loads(r))), b, r, n)
                         for b, r, n in found[start]), reverse=True)
        require(scored, ('no compiled candidate', row['start']))
        require(len({(b, r) for s_, b, r, n in scored if s_ == scored[0][0]}) == 1, ('ambiguous best candidate', row['start']))
        _, body, rels, name = scored[0]
        rels = json.loads(rels)
        for f in rels:
            if f['referent'][0] == 'symbol':
                f['referent'][1] = plain(f['referent'][1])
        got = compare(target, body, rels)
        records.append(dict(start=start, end=start + len(target), symbol=plain(name), key=row['key'],
                            source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(target), relocations=rels,
                            constants=constants(img, start, rels), **got))
        blob += body
    doc = dict(target_sha256=TARGET, bodies_sha256=digest(bytes(blob)), records=records)
    doc['totals'] = totals_of(records)
    return doc, bytes(blob)


def register(doc):
    """Write this packet's windows; a copy entry named in plan.json is replaced, any other covering window is kept."""
    plan = {int(r['start'], 16): r for r in PLAN['windows']}
    replaced = {r['replaces'] for r in PLAN['windows'] if r.get('replaces')}
    prior = {w['id']: w for w in load_registry(ROOT)['windows'] if w['id'] in replaced}
    others = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                    if w['target'] == 'node115' and not w['id'].startswith(PREFIX) and w['id'] not in replaced)
    shard = json.loads(SHARD.read_text(encoding="utf-8")) if SHARD.exists() else dict(schema_version=1, windows=[])
    for w in shard['windows']:
        if w['id'].startswith(PREFIX) and w.get('prior_candidate', {}).get('id') in replaced:
            prior.setdefault(w['prior_candidate']['id'], w['prior_candidate'])
    shard['windows'] = [w for w in shard['windows'] if not w['id'].startswith(PREFIX)]
    added = 0
    for i, r in enumerate(doc['records']):
        row = plan[r['start']]
        require(bool(r['differing_offsets']) == bool(row.get('partial')), 'only planned partial windows may differ')
        if any(a < r['end'] and r['start'] < b for a, b in others):
            print('already registered', hex(r['start']))
            continue
        w = dict(id=PREFIX + f"{r['start']:x}", label=row['what'] + f" (0x{r['start']:x})",
                 component=row['component'], target='node115', start=r['start'], end=r['end'],
                 target_body_sha256=r['target_body_sha256'],
                 source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'],
                             length=r['end'] - r['start'], body_sha256=r['source_body_sha256']),
                 source_kind=('rustc 1.95.0 ThinLTO build of the committed harness (partial: differing bytes listed in the evidence)'
                              if row.get('partial') else
                              'rustc 1.95.0 ThinLTO build of the committed harness (equal outside unplaced relocation fields)'),
                 boundary_basis='Complete #115 .eh_frame FDE and complete compiler function of the same length',
                 evidence=f'{REL}/comparison.json',
                 relocations=dict(path=f'{REL}/comparison.json', pointer=['records', i, 'relocations']))
        if row.get('dependency'):
            w['dependency'] = row['dependency']
        if row.get('replaces') in prior:
            old = prior[row['replaces']]
            require((old['start'], old['end'], old['target_body_sha256']) == (r['start'], r['end'], r['target_body_sha256']),
                    'replaced entry has another extent')
            w['prior_candidate'] = old
        shard['windows'].append(w)
        added += 1
    SHARD.write_text(json.dumps(shard, separators=(',', ':')) + chr(10), encoding="utf-8")
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        if path == SHARD:
            continue
        other = json.loads(path.read_text(encoding="utf-8"))
        kept = [w for w in other['windows'] if w['id'] not in replaced]
        if len(kept) != len(other['windows']):
            print('replaced', len(other['windows']) - len(kept), 'in', path.name)
            other['windows'] = kept
            path.write_text(json.dumps(other, separators=(',', ':')) + chr(10), encoding="utf-8")
    index, name = ROOT / 'research/byte-windows.json', SHARD.relative_to(ROOT).as_posix()
    old = index.read_text(encoding="utf-8")
    top = json.loads(old)
    require(json.dumps(top, separators=(',', ':')) + chr(10) == old, 'unknown index format')
    if name not in top['shards']:
        top['shards'] = sorted(top['shards'] + [name])
    for file in ('bodies.bin', 'comparison.json'):
        top['evidence_sha256'][f'{REL}/{file}'] = digest((HERE / file).read_bytes())
    index.write_text(json.dumps(top, separators=(',', ':')) + chr(10), encoding="utf-8")
    return added


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    a = ap.parse_args()
    img = image()
    if a.build:
        doc, blob = build_doc(img, a.build)
        if a.write:
            (HERE / 'comparison.json').write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
            (HERE / 'bodies.bin').write_bytes(blob)
    doc = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    print('verified', json.dumps(measure(img, doc, (HERE / 'bodies.bin').read_bytes())))
    for r in doc['records']:
        print(hex(r['start']), r['key'], r['end'] - r['start'], 'bytes, relocation bytes', r['masked_bytes'],
              'differing', r['differing_offsets'], 'constants equal', sum(c['equal'] for c in r['constants']),
              'of', len(r['constants']))
    if a.register:
        print('registered', register(doc))


if __name__ == '__main__':
    main()
