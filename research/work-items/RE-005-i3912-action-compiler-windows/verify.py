"""RE-005 #3912. Compare untouched Rust excerpts, excluding all predicted operands from byte credit."""
from collections import Counter, defaultdict
from functools import cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-payload-links')))
from payload_links import historical_windows
import action_wire_signing_digest_115 as model
from byte_progress import compare, digest, load_registry, require, summarize

NODE = ROOT/'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'research/work-items/RE-005-i3912-'
GROUPS = {'action-rmp-fields': 6, 'action-enum-calls': 5, 'action-payload-links': 2,
          'action-payload-data': 327, 'multisig-rmp-link': 4, 'multisig-outer-writers': 2}
PLACED = {PREFIX+k+'/placed.hex': k for k in GROUPS}
WITHDRAWN = {0x2bd0ef0, 0x4d81e00, 0x4d89700}
OUTER = PREFIX+'multisig-outer-writers/'
SERIALIZERS = 'research/work-items/RE-010-alt-action-serializers/comparison.json'


@cache
def read(path):
    return (ROOT/path).read_bytes()


@cache
def document(path):
    return json.loads(read(path))


@cache
def archive(path, encoding):
    contents = read(path)
    return bytes.fromhex(contents.decode()) if encoding == 'hex' else contents


def source(row):
    src = row['source']
    pos = src.get('offset', 0)
    require(0 <= pos and row['end'] >= row['start'], 'source range')
    body = archive(src['path'], src['encoding'])[pos:pos+row['end']-row['start']]
    require(digest(body) == src['body_sha256'], 'source hash')
    return body


def fields(row):
    ref = row.get('relocations')
    if not ref:
        return []
    obj = document(ref['path'])
    for k in ref['pointer']:
        obj = obj[k]
    return obj


def pairs(windows):
    old = historical_windows()
    require(Counter(PLACED[r['source']['path']] for r in old) == GROUPS, 'historical scope')
    audit = document('research/work-items/RE-005-node115-reuse-callee-audit/table.json')
    require(audit['target_sha256'] == SHA, 'audit target')
    rejected = {int(r['start'], 16) for r in audit['rows'] if r['verdict'] in audit['fail']}
    require({w['start'] for w in old if w['start'] in rejected and
             PLACED[w['source']['path']] == 'action-enum-calls'} == WITHDRAWN, 'reuse failures')
    ids = {w['id']: w for w in windows}
    for prior in old:
        active = ids.get(prior['id'])
        while active and (active.get('evidence', '').endswith('-relocations-final/comparison.json') or active.get('evidence') in (
            'research/work-items/RE-010-i3912-action-wire-relocations-wave3/comparison.json',
            'research/work-items/RE-010-i3924-action-dispatch-relocations-wave3/comparison.json',
            'research/work-items/RE-010-i3914-l1-shared-relocations-wave3/comparison.json',
        )) and 'prior_candidate' in active:
            nxt = active['prior_candidate']
            require(all(nxt[k] == active[k] for k in ('id', 'start', 'end', 'target_body_sha256')), 'wave3 identity')
            active = nxt
        if prior['start'] in WITHDRAWN:
            if active:
                path = active['source']['path']
                require('/placed.' not in path and not path.endswith('/RE-010-alt-action-serializers/bodies.bin'),
                        'withdrawn copy still active')
            continue
        require(active and '/placed.' not in active['source']['path'], 'missing compiler window')
        yield active, prior


@cache
def serializer_indices():
    """Bind the 330 complete RE-010 records to their pre-OrderWire indices."""
    doc = document(SERIALIZERS)
    require(doc['target_sha256'] == SHA, 'serializer target')
    live = {r['start']: (i, r) for i, r in enumerate(doc['records'])}
    require(len(live) == len(doc['records']), 'duplicate serializer address')
    selected, indices = [], {}
    for prior in historical_windows():
        if prior['start'] in WITHDRAWN or prior['source']['path'].startswith(OUTER):
            continue
        while '/placed.' in prior['source']['path']:
            prior = prior['prior_candidate']
        if prior['evidence'] == SERIALIZERS:
            i, record = live[prior['start']]
            old = prior['relocations']['pointer'][1]
            selected.append([old, record])
            indices[prior['start']] = (old, i)
    # This commits to the old order, symbols, referents and every field. Only
    # the location of each complete record within the current list may change.
    blob = json.dumps(sorted(selected), separators=(',', ':'), sort_keys=True).encode()
    require(len(indices) == 330 and digest(blob) ==
            '97692f01966a9ccbf5339a1921f70879d1c31c061c2ec3a2c323c9983d90d80d',
            'selected serializer records changed')
    return indices


def compare_one(image, row, prior):
    a, end = row['start'], row['end']
    require(row['target'] == 'node115' and row['component'] == 'action-wire' and 'dependency' not in row,
            'wrong owner')
    require(image.exact_fde(a) == (a, end), 'extent')
    offset = image.offset(a)
    target = image.blob[offset:offset+end-a]
    require(digest(target) == row['target_body_sha256'], 'target hash')
    require(prior['source']['path'] in PLACED, 'expected historical placement')
    name = PLACED[prior['source']['path']]
    for k in ('id', 'target', 'component', 'start', 'end', 'target_body_sha256'):
        require(prior[k] == row[k], 'identity')
    if name == 'multisig-outer-writers':
        flavor = {0x2d45780: 'collection', 0x4d91dd0: 'sequence'}[a]
        require(row['source']['path'] == OUTER+flavor+'.hex' and row['source']['offset'] == 0
                and row['relocations'] == dict(path=OUTER+'compiler.json', pointer=[flavor, 'fields']),
                'linked MultiSig source')
        compiled = document(OUTER+'compiler.json')[flavor]
        require(compiled['body_sha256'] == row['source']['body_sha256'], 'linked digest')
    else:
        original = prior
        while '/placed.' in original['source']['path']:
            original = original['prior_candidate']
        for key in ('source', 'evidence'):
            require(original[key] == row[key], 'compiler source changed')
        if original['evidence'] == SERIALIZERS:
            old, current = serializer_indices()[a]
            for w, index in ((original, old), (row, current)):
                require(w['relocations'] == dict(path=SERIALIZERS, pointer=['records', index, 'relocations']),
                        'serializer pointer')
        else:
            require(original['relocations'] == row['relocations'], 'compiler source changed')
        require(row['source']['path'].endswith(('/bodies.bin', '/rebuilt.bin', '/rebuilt.hex')), 'compiler path')
    rust, predicted = source(row), source(prior)
    masks, remainder = fields(row), fields(prior)
    allowed = set()
    for f in masks:
        off = f['offset']
        require(f.get('kind', f.get('type')) in (2, 4, 9) and f.get('width', 4) == 4
                and 0 <= off <= len(rust)-4, 'field')
        allowed.update(range(off, off+4))
    require(len(allowed) == 4*len(masks) and len(masks) > len(remainder), 'overlapping or missing fields')
    changed = {i for i, (x, y) in enumerate(zip(rust, predicted, strict=True)) if x != y}
    require(changed and changed <= allowed, 'changes outside compiler fields')
    observed = compare(rust, target, masks)
    diagnostic = compare(predicted, target, remainder)
    require(observed['relocation_qualified'] and not observed['raw_equal']
            and diagnostic['relocation_qualified'], 'comparison')
    return dict(id=row['id'], start=a, end=end, group=name, compiler=row['source']['body_sha256'],
                target=row['target_body_sha256'], masks=len(masks), compiler_equal=observed['raw_equal_bytes'],
                diagnostic_equal=diagnostic['raw_equal_bytes']), observed, diagnostic


def analyze(image, windows):
    require(digest(image.blob) == SHA, 'digest')
    rows, counts = [], Counter()
    observed, diagnostic = defaultdict(list), defaultdict(list)
    for row, prior in pairs(windows):
        record, raw, placed = compare_one(image, row, prior)
        name = record['group']
        rows.append(record)
        counts[name] += 1
        for key in (name, 'all'):
            observed[key].append(raw)
            diagnostic[key].append(placed)
    expected = dict(GROUPS)
    expected['action-enum-calls'] -= len(WITHDRAWN)
    require(counts == expected and len(set(r['start'] for r in rows)) == len(rows), 'scope')
    return dict(target_sha256=SHA, withdrawn=sorted(WITHDRAWN), active={k: summarize(v) for k, v in observed.items()},
                diagnostic_only={k: summarize(v) for k, v in diagnostic.items()},
                rows=sorted(rows, key=lambda r: r['start']))


if __name__ == '__main__':
    report = analyze(model.load_image(NODE, SHA), load_registry(ROOT)['windows'])
    txt = json.dumps(report, sort_keys=True, separators=(',', ':'))+'\n'
    if '--write' in sys.argv:
        (HERE/'comparison.json').write_text(txt)
    require(txt == (HERE/'comparison.json').read_text(), 'comparison drift')
    print('node115', SHA)
    print('withdrawn', list(map(hex, report['withdrawn'])))
    for k in [*GROUPS, 'all']:
        print(k, report['active'][k])
    print('predictions only', report['diagnostic_only']['all'])
