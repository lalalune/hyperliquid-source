"""Replay complete #115 Storage caller records using the original referent classifier.

Every row of each listed input is used, in order, including regressions. Primary
records carry whole functions. No individual operands are borrowed across builds.
"""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PREFIX = HERE.parent / 'RE-009-i3910-storage-reference-check'
sys.path.insert(0, str(PREFIX))
import verify  # noqa: E402
import refs  # noqa: E402

BINARY = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# These groups are different compiler contexts. Family-level agreement here
# does not establish one binary that achieves all of the results at once.
INPUTS = [
    ('bundle-reference', 'review.json'),
    ('journal-reference', 'records.json'),
    ('journal-more', 'records.json'),
    ('router-reference', 'review.json'),
    ('load-reference', 'records.json'),
    ('decode-reference', 'records.json'),
    ('save-reference', 'records.json'),
    ('save-reference', 'context.json'),
    ('snapshot-reference', 'records.json'),
    ('scan-reference', 'records.json'),
    ('marker-reference', 'natural.json'),
    ('shell-reference', 'records.json'),
    ('visitor-reference', 'records.json'),
    ('joins-reference', 'records.json'),
    ('owned-reference', 'records.json'),
    ('writer-reference', 'records.json'),
    ('index-reference', 'records.json'),
    ('hub-reference', 'records.json'),
    ('construct-followup', 'records.json'),
    ('save-followup', 'records.json'),
    ('height-followup', 'records.json'),
    ('owned-followup', 'records.json'),
    ('prune-followup', 'records.json'),
    ('owned-open-link', 'records.json'),
    ('forward-followup', 'records.json'),
    ('checked-reference', 'records.json'),
    ('decode-followup', 'records.json'),
    ('writer-followup', 'records.json'),
    ('hub-followup', 'records.json'),
    ('decode-full', 'records.json'),
    ('scan-pair', 'records.json'),
    ('spec35', 'records.json'),
]
# Extra rows cover the other Storage functions, excluded from the original
# review. Their output is reported separately from measured improvements.
EXTENSIONS = [
    ('five-reference', 'records.json'),
    ('twin-reference', 'records.json'),
    ('primary-reference', 'records.json'),
    ('extra-reference', 'records.json'),
    ('primary-followup', 'records.json'),
    ('twin-followup', 'records.json'),
]
REPLACED = {
    ('construct-followup', '0x5b57a00'): 'writer-reference',
    ('save-followup', '0x25d3f20'): 'save-reference',
    ('height-followup', '0x57c49f0'): 'writer-reference',
    ('height-followup', '0x57c5120'): 'writer-reference',
    ('owned-followup', '0x57c6530'): 'owned-reference',
    ('prune-followup', '0x38c51f0'): 'save-reference',
    ('owned-open-link', '0x57c6530'): 'owned-followup',
    ('forward-followup', '0x5b57860'): 'writer-reference',
    ('primary-followup', '0x5828a30'): 'primary-reference',
    ('twin-followup', '0x51b2d90'): 'twin-reference',
    ('twin-followup', '0x5b0a510'): 'twin-reference',
    ('twin-followup', '0x5b0d4b0'): 'twin-reference',
    ('twin-followup', '0x5b27940'): 'twin-reference',
    ('decode-followup', '0x1968f20'): 'decode-reference',
    ('writer-followup', '0x422f320'): 'save-reference',
    ('hub-followup', '0x38b3ad0'): 'hub-reference',
    ('hub-followup', '0x4e33ef0'): 'hub-reference',
    ('decode-full', '0x1968f20'): 'decode-followup',
    ('scan-pair', '0x2698000'): 'scan-reference',
    ('spec35', '0x2698000'): 'scan-pair',
}
ACCEPTED = frozenset(refs.SAME)
CLASSES = (*refs.SAME, 'cell', 'callees', 'other', 'position')


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def read_json(p):
    return json.loads(p.read_bytes())


def source_rows(group, name):
    p = HERE.parent / ('RE-009-i3910-' + group) / name
    rows = read_json(p)
    if group == 'marker-reference':
        # The separate line-number calibration is diagnostic only.
        return rows['records']
    if group == 'save-reference' and name == 'context.json':
        # All three callers of the four-CGU directory scanner comparison.
        # The alternate prune row is a control for the primary prune link.
        return rows['scanners']
    if group == 'decode-followup':
        require(len(rows) == 12 and rows[0]['start'] == '0x1968f20', group + ' caller')
        return rows[:1]
    if group == 'decode-full':
        require(len(rows) == 13 and rows[0]['start'] == '0x1968f20', group + ' caller')
        return rows[:1]
    if group == 'decode-reference':
        # The reader and its children share a file. Only the reader is a
        # subject of that experiment. 0x41d5d90 also has its own root row.
        require(len(rows) == 8 and rows[0]['start'] == '0x1968f20', 'reader scope')
        return rows[:1]
    return [rows] if isinstance(rows, dict) else rows


def totals(rows):
    scores = Counter(f['class'] for r in rows for f in r['fields'])
    require(set(scores) <= set(CLASSES), 'unknown class')
    clean = [r for r in rows if all(f['class'] in ACCEPTED for f in r['fields'])]
    partial = [r for r in rows if all(f['class'] in ACCEPTED or f['class'] == 'cell' for f in r['fields'])]
    return dict(callers=len(rows), bytes=sum(r['bytes'] for r in rows),
                fields=sum(scores.values()), accepted=sum(scores[k] for k in ACCEPTED),
                writable=scores['cell'], differing=sum(scores[k] for k in ('callees', 'other', 'position')),
                all_equal=len(clean), all_equal_bytes=sum(r['bytes'] for r in clean),
                only_writable=len(partial) - len(clean), classes={k: scores[k] for k in CLASSES})


def compatible(before, after):
    address = before['start']
    for k in ('start', 'bytes', 'sha256'):
        require(before[k] == after[k], address + ' changed ' + k)
    # A compiler can choose an interior pointer in place of a section
    # symbol plus displacement. Each symbol and delta is checked directly
    # against the same instruction by verify.check, before comparison.
    require([(f['offset'], f['kind']) for f in before['fields']] ==
            [(f['offset'], f['kind']) for f in after['fields']], address + ' different compiler fields')


def compare(before, after):
    compatible(before, after)
    counts = Counter()
    for left, right in zip(before['fields'], after['fields']):
        x, y = left['class'], right['class']
        if x not in ACCEPTED and y in ACCEPTED:
            counts['resolved'] += 1
        elif x in ACCEPTED and y not in ACCEPTED:
            counts['regressed'] += 1
        if (x == 'cell') != (y == 'cell'):
            counts['cell_change'] += 1
        if (left['delta'], left['to']) != (right['delta'], right['to']):
            counts['symbol_base_changed'] += 1
    return counts


def controls(target, rows):
    from copy import deepcopy
    n = verify.controls(target, rows)
    subject = next(r for r in rows if len(r['fields']) > 2)
    for key in ('start', 'bytes', 'sha256', 'offset', 'kind', 'count', 'order'):
        damaged = deepcopy(subject)
        if key == 'count':
            damaged['fields'].pop()
        elif key == 'order':
            damaged['fields'].reverse()
        elif key in ('offset', 'kind'):
            damaged['fields'][0][key] += 1
        else:
            damaged[key] = None
        try:
            compatible(subject, damaged)
        except ValueError:
            n += 1
            continue
        raise ValueError('accepted damaged ' + key)
    return n


def baseline_rows(path, expected):
    raw = (HERE / 'baseline' / path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, path + ' baseline drift')
    return json.loads(raw)


def newer_baseline(target, current):
    # The separate #3910 comparison at 96d33eee31 included 29 extra
    # callers, and regenerated 14 whole rows from the original sample.
    source = baseline_rows('extended.json', 'e1a89fb06745838b4a572fd19742df81e9c23206c201d84c3328c23ab555e13a')
    keys = [x['start'] for x in source]
    require(len(set(keys)) == len(keys) == 126, 'second baseline')
    before = totals(source)
    require((before['bytes'], before['fields'], before['accepted'], before['differing']) ==
            (104014, 2977, 2470, 356), 'second baseline counts')
    changes = Counter()
    for row in source:
        verify.check(target, row)
        changes.update(compare(row, current[row['start']]))
    now = totals([current[k] for k in keys])
    require(before['accepted'] + changes['resolved'] - changes['regressed'] == now['accepted'],
            'second baseline comparison')
    return dict(baseline=before, changes=dict(changes), result=now)


def add_extensions(target, current, origin, counted):
    reports = []
    for group, name in EXTENSIONS:
        extended = source_rows(group, name)
        require(extended and len({r['start'] for r in extended}) == len(extended),
                group + ' empty or repeated extension')
        delta = Counter()
        for r in extended:
            s = r['start']
            prior = REPLACED.get((group, s))
            require(s in counted and origin.get(s) == prior, group + ' duplicate or foreign row ' + s)
            verify.check(target, r)
            if prior is not None:
                delta.update(compare(current[s], r))
            current[s], origin[s] = r, group
        reports.append(dict(group=group, name=name, starts=[r['start'] for r in extended],
                            changes=dict(delta), result=totals(extended)))
    return reports


def review():
    target = refs.Target()
    require(hashlib.sha256(target.elf.data).hexdigest() == BINARY, 'wrong node')
    baseline = baseline_rows('records.json', '90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342')
    original = {r['start']: r for r in baseline}
    require(len(original) == len(baseline) == 97, 'old callers')
    for r in baseline:
        verify.check(target, r)
    before = totals(baseline)
    require((before['bytes'], before['fields'], before['accepted'], before['writable'],
             before['differing']) == (89314, 2555, 2043, 151, 361), 'old result')
    current = original.copy()
    reports = []
    origin = {s: 'storage-reference-check' for s in original}
    for group, name in INPUTS:
        rows = source_rows(group, name)
        require(rows and len({r['start'] for r in rows}) == len(rows), group + ' repeated caller')
        delta = Counter()
        for r in rows:
            s = r['start']
            require(s in original, group + ' uncounted caller ' + s)
            prior = 'load-reference' if name == 'context.json' else 'storage-reference-check'
            prior = REPLACED.get((group, s), prior)
            require(origin[s] == prior, group + ' duplicate profile ' + s)
            verify.check(target, r)
            delta.update(compare(current[s], r))
            current[s], origin[s] = r, group
        reports.append(dict(group=group, name=name, starts=[r['start'] for r in rows],
                            changes=dict(delta), result=totals(rows)))
    final = list(current.values())
    after = totals(final)
    require((after['callers'], after['bytes'], after['fields']) ==
            (before['callers'], before['bytes'], before['fields']), 'denominator changed')
    delta = Counter()
    pending = ['caller\toffset\tprior\tcurrent\tprofile\treferent']
    for s, r in current.items():
        delta.update(compare(original[s], r))
        for prior, f in zip(original[s]['fields'], r['fields']):
            if f['class'] not in ACCEPTED:
                pending.append('\t'.join((s, hex(f['offset']), prior['class'], f['class'], origin[s], f['to'])))
    require(before['accepted'] + delta['resolved'] - delta['regressed'] == after['accepted'], 'change totals')
    # The 61-byte address now belongs to consensus. Preserve it for
    # comparability, but exclude it from the Storage-only subtotal.
    first_party = {hex(a) for a in verify.storage()} - {'0x5a2ee00'}
    # Keep the original compiler profile for the eight-byte BTree entry
    # separately. Upstream 9b47f3206e assigns it to rust-alloc.
    require('0x51eb190' not in first_party and len(first_party) == 142, 'registered scope')
    counted = first_party | {'0x51eb190'}
    require(set(current) - counted == {'0x5a2ee00'}, 'ownership differs')
    storage = [r for s, r in current.items() if s in counted]
    extensions = add_extensions(target, current, origin, counted)
    for s, r in current.items():
        if s not in original:
            for f in r['fields']:
                if f['class'] not in ACCEPTED:
                    pending.append('\t'.join((s, hex(f['offset']), '-', f['class'], origin[s], f['to'])))
    full = [current[s] for s in sorted(counted, key=lambda s: int(s, 16)) if s in current]
    profiles = ['start\tbytes\tprofile\tfields\taccepted\twritable\tdiffering']
    for row in full:
        stats = totals([row])
        profiles.append('\t'.join(map(str, (row['start'], row['bytes'], origin[row['start']],
                                           stats['fields'], stats['accepted'], stats['writable'],
                                           stats['differing']))))
    expanded = totals(full)
    require((len(counted), expanded['callers'], expanded['bytes'], expanded['fields']) ==
            (143, 143, 116420, 3272), 'incomplete Storage compiler records')
    report = dict(target=BINARY, extensions=extensions, expanded=expanded, baseline=before,
                  first_party=totals([r for r in full if r['start'] in first_party]),
                  tracker_dependency=totals([current['0x51eb190']]),
                  subsequent_comparison=newer_baseline(target, current),
                  steps=reports, changes=dict(delta), combined=after,
                  storage_subset=totals(storage), other_storage=sorted(counted - set(current), key=lambda s: int(s, 16)),
                  controls_rejected=controls(target, final))
    return report, '\n'.join(pending) + '\n', '\n'.join(profiles) + '\n', full


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, pending, profiles, _ = review()
    for name, text in [('review.json', json.dumps(report, indent=2) + '\n'), ('remaining.tsv', pending),
                       ('profiles.tsv', profiles)]:
        if args.write:
            (HERE / name).write_text(text)
        else:
            require((HERE / name).read_text() == text, name + ' differs')
    for key in ('baseline', 'changes', 'combined', 'storage_subset', 'expanded', 'controls_rejected'):
        print(key, report[key])


if __name__ == '__main__':
    main()
