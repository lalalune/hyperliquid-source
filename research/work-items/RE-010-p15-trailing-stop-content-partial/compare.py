"""Compare compiled serde Content decoders from the RE-010 action harness with node #115.

  python3 compare.py                      verify the stored result
  python3 compare.py --build DIR --write  extract the bodies from a build of the RE-010 harness
  python3 compare.py --register           write the registry shard
"""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = ROOT / 'research/byte-windows/dep-vendored-crates-p15.json'
SPEC = importlib.util.spec_from_file_location(
    're010', ROOT / 'research/work-items/RE-010-alt-action-deserializers/rebuild.py')
RE010 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RE010)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
PLAN = json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))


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


def extract(build, img):
    """For each planned window: compiled functions whose symbol contains the pattern and whose length is the target's."""
    want = {int(r['start'], 16): r for r in PLAN['windows']}
    found = {a: set() for a in want}
    for path in sorted(Path(build).rglob('*.o')):
        if path.read_bytes()[:4] != bytes.fromhex('7f454c46'):
            continue
        for name, body, fixups in RE010.read_object(path)[0]:
            for a, row in want.items():
                if row['symbol_pattern'] in name and len(body) == len(img.body(a)):
                    found[a].add((bytes(body), json.dumps([f for f, _ in fixups], sort_keys=True), name))
    return found


def measure(img, doc, blob):
    require(doc['target_sha256'] == TARGET, 'target')
    require(doc['bodies_sha256'] == digest(blob), 'bodies digest')
    totals = dict(windows=0, bytes=0, raw_equal_bytes=0)
    for r in doc['records']:
        target = img.body(r['start'])
        require(len(target) == r['end'] - r['start'], 'target extent is not one complete FDE')
        require(digest(target) == r['target_body_sha256'], 'target body')
        body = blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]
        require(digest(body) == r['source_body_sha256'], 'source body')
        got = compare(target, body, r['relocations'])
        for k in ('raw_equal_bytes', 'masked_bytes', 'differing_offsets'):
            require(got[k] == r[k], k)
        totals['windows'] += 1
        totals['bytes'] += len(body)
        totals['raw_equal_bytes'] += got['raw_equal_bytes']
    require(totals == doc['totals'], 'totals')
    return totals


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
        got = compare(target, body, rels)
        records.append(dict(start=start, end=start + len(target), symbol=name, type=row['type'],
                            source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(target), relocations=rels, **got))
        blob += body
    doc = dict(target_sha256=TARGET, bodies_sha256=digest(bytes(blob)), records=records)
    doc['totals'] = dict(windows=len(records), bytes=sum(r['end'] - r['start'] for r in records),
                         raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records))
    return doc, bytes(blob)


def register(doc):
    """Write this packet's windows to the shard, skipping extents another registered window already covers."""
    prefix = 'node115-vc15-content-'
    others = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                    if w['target'] == 'node115' and not w['id'].startswith(prefix))
    shard = json.loads(SHARD.read_text(encoding="utf-8")) if SHARD.exists() else dict(schema_version=1, windows=[])
    shard['windows'] = [w for w in shard['windows'] if not w['id'].startswith(prefix)]
    added = 0
    for i, r in enumerate(doc['records']):
        if any(a < r['end'] and r['start'] < b for a, b in others):
            print('already registered', hex(r['start']))
            continue
        shard['windows'].append(dict(
            id=prefix + f"{r['start']:x}",
            label=f"Decoder of {r['type']} (serde 1.0.229 ContentDeserializer::deserialize_struct; partial)",
            component='action-wire', dependency='vendored-crates', target='node115',
            start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'],
                        length=r['end'] - r['start'], body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO build of the RE-010 action harness (partial: differing bytes listed)',
            boundary_basis='Complete #115 .eh_frame FDE and complete compiler function of the same length',
            evidence=f'{REL}/comparison.json',
            relocations=dict(path=f'{REL}/comparison.json', pointer=['records', i, 'relocations'])))
        added += 1
    SHARD.write_text(json.dumps(shard, separators=(',', ':')) + chr(10), encoding="utf-8")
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
        print(hex(r['start']), r['type'], r['raw_equal_bytes'], '/', r['end'] - r['start'],
              'differing offsets', r['differing_offsets'])
    if a.register:
        print('registered', register(doc))


if __name__ == '__main__':
    main()
