"""Replay all three first-party records and compare fields with their original Rust object extracts."""
import argparse
import copy
from collections import Counter
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from rebuild import HERE, JOBS, digest, need, refs, verify  # noqa: E402

WI = Path('research/work-items')
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def prior(label):
    if label == 'snapshot':
        data = json.loads((WI / 'RE-009-i3910-archive-decoders/objects.json').read_text(encoding="utf-8"))['misc']
        section = data['sections'][data['symbol']]
        return section['sha256'], [tuple(row[:3]) for row in section['refs']]
    if label == 'entry8':
        data = json.loads((WI / 'RE-009-i3910-entry8/records.json').read_text(encoding="utf-8"))
        sha, fields = data['object_sha256'], data['fields']
    else:
        data = json.loads((WI / 'RE-009-i3910-archive-private-placement/records.json').read_text(encoding="utf-8"))['subject']
        sha, fields = data['body_sha256'], data['relocations']
    return sha, [(f['offset'], f['kind'], f['addend']) for f in fields]


def check(target, row, trace, spec):
    start, label, _, _, length, count, unplaced = spec
    verify.check(target, row)
    need(row['start'] == trace['start'] == hex(start), f'{label} address')
    need(len(row['fields']) == len(trace['fields']) == count, f'{label} field count')
    need(row['bytes'] == length and trace['target'] == digest(target.elf.body(start, length)),
         f'{label} target')
    sha, fields = prior(label)
    need(sha == trace['unplaced'] == unplaced, f'{label} object digest')
    need(fields == [(f['offset'], f['kind'], c['addend']) for f, c in zip(row['fields'], trace['fields'])],
         f'{label} relocation map')
    for f, c in zip(row['fields'], trace['fields']):
        at = start + f['offset']
        need(c['offset'] == f['offset'], 'offset')
        need(c['observed'] == hex(at + target.node.displacement(at) - c['addend']), 'symbol base')
        options = c['candidates']
        need(options == sorted(set(options), key=lambda s: int(s, 16)), 'candidate order')
        need(c['found'] is (c['observed'] in options), 'candidate membership')
        computed = refs.judge(target, start, {**f, 'class': ''}, c['found'])
        need(computed == f['class'], 'resolver class')
        if 'function' in f['compiled']:
            need('masked_bodies' in c and all(int(a, 16) in target.elf.fdes for a in c['masked_bodies']),
                 'callee candidates')
            if f['class'] in ('callees', 'code'):
                need(f['to'] in c['masked_bodies'], 'observed child omitted')


def selected(row, at):
    field, = (field for field in row['fields'] if field['offset'] == at)
    return field


def follow(rows, parent, at, addr):
    f = selected(parent, at)
    want = f['compiled']
    need(f['class'] == 'code' and f['to'] == hex(addr), 'callee edge')
    options = [r for r in rows if r['start'] == f['to'] and r['symbol'] == want['function']
               and r['bytes'] == want['size'] and r['sha256'] == want['sha256']
               and [field['offset'] for field in r['fields']] == want['fields']]
    need(options and all(other == options[0] for other in options),
         f"{parent['start']} +{at:#x}: missing or differing compiled edges")
    return options[0]


def helpers(target, records, rows):
    for r in rows:
        verify.check(target, r)
    snap, _, store = records
    option = follow(rows, snap, 0x709, 0x2009c20)
    need(follow(rows, snap, 0xd85, 0x2009c20) == option, 'distinct Option methods')
    nested = follow(rows, option, 0x55, 0x211eb80)
    need(follow(rows, option, 0x81, 0x211eb80) == nested, 'distinct nested methods')
    readers = [follow(rows, nested, off, 0x200df20) for off in (84, 138, 186)]
    need(readers[0] == readers[1] == readers[2], 'distinct text readers')
    chain = [option, nested, readers[0]]
    need([r['bytes'] for r in chain] == [257, 344, 401], 'snapshot child extents')
    need(all(f['class'] in refs.SAME for r in chain for f in r['fields']), 'snapshot child reference')
    print('snapshot chain', verify.summary(chain))
    edges = [(0x193, 0x4e3a980), (0x225, 0x5af60d0), (0x2f7, 0x5af60d0),
             (0x311, 0x57e1970), (0x46b, 0x58287c0)]
    children = [follow(rows, store, *e) for e in edges]
    need(children[1] == children[2], 'distinct archive encoders')
    for child in [children[i] for i in (0, 1, 3, 4)]:
        print('writer child', child['start'], verify.summary([child]))
    return chain


def inventory(folder, records, traces, attempts):
    import csv
    with (folder / 'compiler.tsv').open() as source:
        objects = {(r['group'], r['unit']): r['sha256'] for r in csv.DictReader(source, delimiter='\t')}
    for row, trace in [*zip(records, traces), *((a['record'], a['trace']) for a in attempts)]:
        name = row['harness'].split('/')[-1]
        need((name, trace['unit']) in objects, 'missing root object')
        for f, c in zip(row['fields'], trace['fields']):
            if 'function' not in f['compiled']:
                continue
            binding = c['binding']
            if binding['unit'] != 'rustlib':
                need(objects.get((name, binding['unit'])) == binding['sha256'], 'callee object')
            need(binding['section'] > 0 and binding['value'] >= 0 and binding['symbol'], 'callee symbol')


def negatives(target, attempts, records):
    from rebuild import trials
    need(len(attempts) == len(trials()), 'trial count')
    for attempt, (label, spec) in zip(attempts, trials()):
        row = attempt['record']
        need(attempt['trial'] == label, 'trial order')
        check(target, row, attempt['trace'], spec)
        for r in attempt['children']:
            verify.check(target, r)
        need(row['sha256'] == next(r for r in records if r['start'] == row['start'])['sha256'],
             'different fixed bytes')
        if label == 'one-layer':
            for at in (0x709, 0xd85):
                f = selected(row, at)
                need(f['class'] == 'other' and f['compiled']['size'] == 481, 'one-layer control')
        elif label == 'isolated':
            for at in (0x709, 0xd85):
                f = selected(row, at)
                need(f['class'] == 'callees' and f['compiled']['size'] == 257, 'isolated option')
            option, = (r for r in attempt['children'] if r['start'] == '0x2009c20')
            for at in (0x55, 0x81):
                f = selected(option, at)
                need(f['class'] == 'other' and f['compiled']['size'] == 400, 'isolated child')
        else:
            want = 1453 if label == 'private' else 1549
            f = selected(row, 0xd3)
            need(f['class'] == 'other' and f['compiled']['size'] == want, 'archive tracker control')
        print('control', label, verify.summary([row]))


def diagnostics(target, store):
    # Earlier rejected archive contexts. Never merge these fields into the primary record.
    rows = json.loads((HERE / 'variants.json').read_text(encoding="utf-8"))
    need(len(rows) == 8 and len({r['harness'] for r in rows}) == 8, 'writer diagnostic count')
    for r in rows:
        verify.check(target, r)
        need(r['start'] == store['start'] and r['sha256'] == store['sha256'], 'writer diagnostic root')
        need(sum(f['class'] in refs.SAME for f in r['fields']) <
             sum(f['class'] in refs.SAME for f in store['fields']), 'writer diagnostic improved')
    print('additional rejected writer contexts', len(rows))


def controls(target, records, traces, children):
    def reject(name, action):
        try:
            action()
        except (ValueError, AssertionError, SystemExit):
            return
        raise ValueError(f'{name} accepted')

    counts = Counter()
    for row, trace, spec in zip(records, traces, JOBS):
        for index, field in enumerate(row['fields']):
            changes = {'destination': lambda f: f.update(to='wrong'),
                       'class': lambda f: f.update({'class': 'wrong'})}
            if field['class'] == 'code':
                changes['callee digest'] = lambda f: f['compiled'].update(sha256='0' * 64)
            if 'arms' in field['compiled'] and field['class'] == 'table':
                changes['switch arm'] = lambda f: f['compiled']['arms'].__setitem__(0, -1)
            if field['class'] == 'location':
                changes['panic line'] = lambda f: f['compiled']['location'].__setitem__(1, -1)
            for name, corrupt in changes.items():
                bad = copy.deepcopy(row)
                corrupt(bad['fields'][index])
                reject(name, lambda: verify.check(target, bad))
                counts[name] += 1
            bad = copy.deepcopy(trace)
            bad['fields'][index]['found'] ^= True
            reject('membership', lambda: check(target, row, bad, spec))
            counts['membership'] += 1
        bad = copy.deepcopy(row)
        bad['fields'].pop()
        reject('dropped field', lambda: verify.check(target, bad))
        counts['dropped field'] += 1
        bad = dict(row, sha256='0' * 64)
        reject('root digest', lambda: verify.check(target, bad))
        counts['root digest'] += 1
    # Body-equivalent substitutions do not establish the actual child. The strengthened
    # checks must reject a different Rust label or an incompatible copy in the set.
    aliases = copy.deepcopy(children)
    for child in aliases:
        if child['start'] == '0x211eb80' and '4Coin' in child['symbol']:
            child['symbol'] = 'different_newtype'
    reject('changed alias', lambda: helpers(target, records, aliases))
    counts['changed alias'] += 1
    store = records[2]
    different = copy.deepcopy(follow(children, store, 0x311, 0x57e1970))
    different['fields'][0]['to'] = 'wrong'
    reject('divergent copy', lambda: follow([*children, different], store, 0x311, 0x57e1970))
    counts['divergent copy'] += 1
    print('corruptions rejected', sum(counts.values()), dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=HERE)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    target = refs.Target()
    need(digest(target.elf.data) == PIN, 'node #115 digest')
    records = json.loads((args.folder / 'records.json').read_text(encoding="utf-8"))
    traces = json.loads((args.folder / 'candidates.json').read_text(encoding="utf-8"))
    need(len(records) == len(traces) == len(JOBS), 'record count')
    if args.folder.resolve() != HERE and (HERE / 'records.json').is_file():
        expected = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
        need(len(expected) == len(records), 'baseline row count')
        for actual, saved in zip(records, expected):
            def signatures(record):
                return [(f['offset'], f['kind'], f['delta'], f['to'], f['class'],
                         f['compiled'].get('size'), f['compiled'].get('sha256'))
                        for f in record['fields']]
            need(signatures(actual) == signatures(saved), f"{actual['start']} direct field drift")
        print('all direct reference signatures retained')
    for row, trace, spec in zip(records, traces, JOBS):
        check(target, row, trace, spec)
        alternatives = Counter()
        for f, c in zip(row['fields'], trace['fields']):
            if len(c.get('masked_bodies', [])) > 1:
                alternatives['multiple masked bodies'] += 1
            if len(c['candidates']) > 1 and c['found']:
                alternatives['multiple compatible values'] += 1
            if not c['found']:
                alternatives['no compatible value'] += 1
        print(row['start'], verify.summary([row]), dict(alternatives))
    children = json.loads((args.folder / 'children.json').read_text(encoding="utf-8"))
    helpers(target, records, children)
    attempts = json.loads((args.folder / 'trials.json').read_text(encoding="utf-8"))
    inventory(args.folder, records, traces, attempts)
    negatives(target, attempts, records)
    diagnostics(target, records[-1])
    print('PASS node #115', PIN, verify.summary(records))
    if args.self_test:
        controls(target, records, traces, children)


if __name__ == '__main__':
    main()
