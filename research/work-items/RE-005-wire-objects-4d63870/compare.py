"""RE-005 #3912. Independently account for compiler bytes versus placement predictions."""
import argparse
from functools import lru_cache
import json
from pathlib import Path
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = str(HERE.relative_to(ROOT))
sys.path.insert(0, str(ROOT/'research/work-items/RE-010-alt-action-serializers'))
import rebuild as R
from byte_progress import compare, load_registry, require
from byte_windows_io import replace_windows


@lru_cache(None)
def read(path):
    return json.loads(Path(path).read_bytes())


def source(w):
    s = w['source']
    body = Path(s['path']).read_bytes()[s['offset']:][:w['end']-w['start']]
    require(R.digest(body) == s['body_sha256'], 'source digest')
    return body


def restored(w, output, records):
    if 'prior_candidate' in w:
        base = w
        while 'prior_candidate' in base:
            base = base['prior_candidate']
        require(base['source']['path'].endswith('/bodies.bin') and
                all(w[k] == base[k] for k in ('id', 'start', 'end', 'target_body_sha256')), 'original')
        fields = read(base['relocations']['path'])
        for key in base['relocations']['pointer']:
            fields = fields[key]
        return base, source(base), fields

    doc = read(w['evidence'])
    require(doc['target_sha256'] == R.SHA, 'wrong target')
    row, = [r for r in doc['records'] if r['start'] == w['start']]
    require(row['end'] == w['end'], 'record extent')
    obj = doc['compiler']
    if w['start'] in (0x4d3cb30, 0x4d3cf40):
        obj = obj[row['symbol']]
    if w['start'] == 0x50a1ba0:
        obj = obj['field']
    code = bytes.fromhex(obj['code'])
    refs = [dict(offset=f['offset'], width=f.get('width', 4), kind=f['kind'], addend=f['addend'])
            for f in obj['fields']]
    offset = len(output)
    output.extend(code)
    s = dict(path=REL+'/objects.bin', offset=offset, encoding='binary', length=len(code), body_sha256=R.digest(code))
    ref = dict(path=REL+'/comparison.json', pointer=['records', len(records), 'relocations'])
    updated = dict(w, source=s, evidence=ref['path'], relocations=ref,
                   boundary_basis='Complete #115 .text FDE against untouched Rust STT_FUNC and its emitted relocations',
                   source_kind='Rust 1.95.0 ThinLTO object before placement')
    return updated, code, refs


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    t = R.Image(R.NODE.read_bytes())
    text, = [s for s in t.sections if s['name'] == '.text']
    history = read(HERE/'historical.json')
    live = load_registry(ROOT)
    current = {w['id']: w for w in live['windows']}
    updates, records, output = {}, [], bytearray()
    for old in history:
        a, b = old['start'], old['end']
        require(0x471fa30 <= a < 0x5122670 and t.ends[a] == b and
                text['address'] <= a < b <= text['address']+text['size'], 'FDE')
        target = t.body(a)
        require(source(old) == target and old['target_body_sha256'] == R.digest(target), 'diagnostic')
        new, code, refs = restored(old, output, records)
        for f in refs:
            i = f['offset']
            require(code[i:i+4] == bytes(4), 'nonzero object relocation')
        stats = compare(code, target, refs)
        require(stats['relocation_qualified'] and not stats['raw_equal'], 'unexpected comparison')
        for i in (0, len(code)-1):
            bad = bytearray(code)
            bad[i] ^= 1
            if i not in {f['offset']+j for f in refs for j in range(4)}:
                require(not compare(bad, target, refs)['relocation_qualified'], 'fixed byte')
        require(not compare(code, target, refs[1:])['relocation_qualified'], 'missing mask')
        key = old['id']
        require(current[key] in (old, new), 'registry drift '+key)
        updates[key] = new
        records.append(dict(start=a, end=b, id=key, source_offset=new['source']['offset'],
                            source_body_sha256=R.digest(code), source=new['source']['path'],
                            target_body_sha256=R.digest(target), relocations=refs, raw=stats['raw_equal_bytes'],
                            fixed=stats['equal_non_relocation_bytes'], diagnostic=old['evidence']))
    require(len(records) == len(updates) == 58 and len(output) == 14188, 'scope')
    print(R.SHA, 'compiler windows', len(records), 'raw-equal 0, relocation-qualified 58')
    for group in ('original', 'extracted', 'all'):
        rows = [r for r in records if group == 'all' or (group == 'extracted') == (r['source'] == REL+'/objects.bin')]
        print(group, len(rows), 'extent', sum(r['end']-r['start'] for r in rows),
              'raw', sum(r['raw'] for r in rows), 'fixed', sum(r['fixed'] for r in rows),
              'fields', sum(len(r['relocations']) for r in rows))
    doc = dict(target_sha256=R.SHA, records=records)
    pins = live['evidence_sha256'].copy()
    for name, data in [('comparison.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('objects.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        pins[REL+'/'+name] = R.digest(data)
    if args.register:
        replace_windows(ROOT, updates, pins)
    else:
        require(all(current[k] == v for k, v in updates.items()), 'not registered')


if __name__ == '__main__':
    main()
