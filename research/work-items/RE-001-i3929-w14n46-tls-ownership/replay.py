#!/usr/bin/env python3
"""Narrow TLS census replay with current ownership and label provenance checks."""
import bisect
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CENSUS = ROOT / 'research/work-items/RE-002-node115-native-libs-wave3-tls-census'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate_annotation(annotation, rec, owner, evidence, target_body, source_body):
    """A label update is an alias only with exact identity and independently read bytes."""
    require(set(annotation) == {'id', 'start', 'end', 'symbol', 'controls', 'old_label', 'label'},
            'not a label-only record')
    for key in ('id', 'start', 'end'):
        require(annotation[key] == rec[key] == owner[key] == evidence[key], 'annotation identity drift')
    require(owner['target'] == 'node115' and owner['component'] == rec['component'] == 'foundation'
            and owner['dependency'] == rec['dependency'] == 'native-libraries', 'ownership drift')
    require(owner['label'] == annotation['label'] and annotation['label'].endswith(' ' + annotation['symbol']),
            'label drift')
    require(annotation['symbol'] in rec['candidate_symbols']
            and {b['symbol'] for b in evidence['builds']} == {annotation['symbol']}, 'symbol drift')
    require(annotation['controls'] == [], 'unexpected control-handler claim')
    old_label = (f"{rec['crate']} ({rec['candidate_versions'][0]}) {rec['symbol']} "
                 f"(one of {rec['copy_count']} identical bodies)")
    require(annotation['old_label'] == old_label, 'historical label drift')
    require(owner['source']['length'] == len(target_body) == rec['end'] - rec['start'], 'source extent drift')
    require(target_body == source_body, 'current linked source differs from target')
    require(digest(target_body) == rec['target_body_sha256'] == owner['target_body_sha256']
            == owner['source']['body_sha256'] == evidence['sha256'], 'body hash drift')
    require(evidence['unlinked_sha256'] == rec['source_body_sha256'], 'prior source drift')


def reject_overlap(mod, intervals, records):
    starts = [a for a, _ in intervals]
    for rec in records:
        require(not mod.overlaps_any(intervals, starts, rec['start'], rec['end']),
                'competing current/sibling ownership')


def checked_intervals(mod):
    census = read_json(CENSUS / 'census.json')
    records = census['records']
    by_id = {r['id']: r for r in records}
    starts = [r['start'] for r in records]
    data = (ROOT / mod.TARGET).read_bytes()
    require(digest(data) == TARGET == census['target']['sha256'], 'target identity drift')
    text = next(s for s in byte_progress.sections(data) if s['name'] == '.text')
    registry = byte_progress.load_registry(ROOT)
    require(registry['targets']['node115']['sha256'] == TARGET, 'registry target identity drift')
    owners = {}
    intervals = []
    for w in registry['windows']:
        if w['target'] != 'node115':
            continue
        if w['id'].startswith(mod.WINDOW_PREFIX):
            require(w['id'] not in owners and w['id'] in by_id, 'duplicate or unknown census owner')
            r = by_id[w['id']]
            require(all(w[k] == r[k] for k in ('start', 'end', 'component', 'dependency', 'target_body_sha256')),
                    'current owner differs from census')
            candidate = w if w['source']['path'] == str((CENSUS / 'bodies.bin').relative_to(ROOT)) else w['prior_candidate']
            require(candidate['source']['path'] == str((CENSUS / 'bodies.bin').relative_to(ROOT))
                    and candidate['source']['offset'] == r['source_offset']
                    and candidate['source']['body_sha256'] == r['source_body_sha256']
                    and candidate['evidence'] == str((CENSUS / 'census.json').relative_to(ROOT)),
                    'historical candidate drift')
            require(candidate['relocations'] == {'path': str((CENSUS / 'census.json').relative_to(ROOT)),
                    'pointer': ['records', records.index(r), 'relocations']}, 'historical relocation pointer drift')
            owners[w['id']] = w
        else:
            intervals.append((w['start'], w['end']))
    require(set(owners) == set(by_id), 'missing current census owner')
    aliases = []
    for pattern in ('*/records.json', '*/census.json'):
        for path in sorted((ROOT / 'research/work-items').glob(pattern)):
            if path.parent == CENSUS:
                continue
            doc = read_json(path)
            rows = doc.get('records') if isinstance(doc, dict) else doc
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                s, e = row.get('start', row.get('start_va')), row.get('end', row.get('end_va'))
                s = int(s, 0) if isinstance(s, str) else s
                e = int(e, 0) if isinstance(e, str) else e
                if not isinstance(s, int) or not isinstance(e, int) or s >= e:
                    continue
                i = max(0, bisect.bisect_right(starts, s) - 1)
                hits = []
                while i < len(records) and records[i]['start'] < e:
                    if s < records[i]['end']:
                        hits.append(records[i])
                    i += 1
                if not hits:
                    intervals.append((s, e))
                    continue
                # No path/prefix allowlist: an overlap must prove that it only renames
                # the very same registered candidate, otherwise it remains an error.
                require(len(hits) == 1, 'sibling spans multiple census functions')
                rec = hits[0]
                require(isinstance(doc, dict) and doc.get('target_sha256') == TARGET, 'sibling target drift')
                owner = owners[rec['id']]
                evdoc = read_json(ROOT / owner['evidence'])
                require(evdoc['target_sha256'] == TARGET, 'linked evidence target drift')
                matches = [r for r in evdoc['records'] if r['id'] == rec['id']]
                require(len(matches) == 1, 'missing or duplicate linked evidence')
                off = text['offset'] + s - text['address']
                body = data[off:off + e - s]
                source = owner['source']
                linked = (ROOT / source['path']).read_bytes()[source['offset']:source['offset'] + source['length']]
                validate_annotation(row, rec, owner, matches[0], body, linked)
                aliases.append((row, rec, owner, matches[0], body, linked))
    focused = read_json(HERE / 'focused-evidence.json')
    require(focused['target_sha256'] == TARGET, 'focused evidence target drift')
    for key, index in (('label_annotations', 0), ('historical_candidates', 1),
                       ('current_owners', 2), ('linked_evidence', 3)):
        require(sorted(focused[key], key=lambda r: r['id']) ==
                sorted([a[index] for a in aliases], key=lambda r: r['id']),
                'focused evidence drift: ' + key)
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else:
            merged.append((s, e))
    reject_overlap(mod, merged, records)
    return merged, aliases


def verify(mod):
    intervals, aliases = checked_intervals(mod)
    with patch.object(mod, 'load_covered_intervals', return_value=intervals):
        mod.verify()  # All original FDE, TLS, license, source and target checks run.
    controls = 0
    for rec in read_json(CENSUS / 'census.json')['records']:
        # A foreign owner of even one byte, including either boundary, must fail.
        for span in ((rec['start'], rec['end']), (rec['start'], rec['start'] + 1),
                     (rec['end'] - 1, rec['end'])):
            try:
                reject_overlap(mod, [span], [rec])
            except ValueError:
                controls += 1
            else:
                raise ValueError('foreign overlap accepted')
        reject_overlap(mod, [(rec['end'], rec['end'] + 1)], [rec])
    for args in aliases:
        for index, key, value in ((0, 'id', 'foreign'), (0, 'start', args[0]['start'] + 1),
                                  (0, 'end', args[0]['end'] + 1), (0, 'symbol', 'wrong'),
                                  (0, 'old_label', 'wrong'), (0, 'label', 'wrong'),
                                  (2, 'dependency', 'first-party'), (3, 'sha256', '0' * 64)):
            changed = list(copy.deepcopy(args))
            changed[index][key] = value
            try:
                validate_annotation(*changed)
            except ValueError:
                controls += 1
            else:
                raise ValueError('annotation mutation accepted')
        for index in (4, 5):
            changed = list(args)
            changed[index] = bytes([args[index][0] ^ 1]) + args[index][1:]
            try:
                validate_annotation(*changed)
            except ValueError:
                controls += 1
            else:
                raise ValueError('body mutation accepted')
    print(f'Current sharded ownership verified; {len(aliases)} proven label aliases; {controls} mutations rejected')


if __name__ == '__main__':
    spec = importlib.util.spec_from_file_location('tls_census', CENSUS / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    verify(mod)
