#!/usr/bin/env python3
"""Score the FDE residual ledger's neighbour attributions for node #115.

The ledger names an owner for an unmatched function when the nearest matched
windows on both sides share one. Two checks, neither used by that rule:

  forward    functions registered after the ledger's snapshot: their reviewed
             identity (reviewed-later.tsv, frozen from one registry commit)
  locations  functions that reference panic Locations of first-party files:
             the component of those files, read from the target

Without options, recompute both and compare with records.json and README.md.
--write COMMIT freezes reviewed-later.tsv from that commit and rewrites records.json.
The target is read as data and never run.
"""
import collections, hashlib, json, lzma, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'))
import ownership as own  # noqa: E402

# Same snapshot as the held-out reviews. Using the current residuals
# would discard most of the functions whose ownership was later resolved.
LEDGER = PACKET / 'neighbours.tsv.lzma'
PREDICTIONS_SHA256 = '068da79d17593cee321abed43dec0982cbfe6b837c6c4db4b9a9c4bcb02ea5e2'
LATER = PACKET / 'reviewed-later.tsv'
DEP = 'dependency'


def predictions():
    """{function: component, 'dependency' or 'mixed'} from the committed ledger."""
    result = {}
    snapshot = lzma.decompress(LEDGER.read_bytes(), format=lzma.FORMAT_ALONE)
    if hashlib.sha256(snapshot).hexdigest() != PREDICTIONS_SHA256:
        raise ValueError('wrong historical ledger projection')
    for line in snapshot.decode().splitlines()[1:]:
        address, owner = line.split('\t')
        kind, _, name = owner.partition(':')
        result[int(address, 16)] = 'mixed' if not kind else DEP if kind == DEP else name
    return result


def freeze(commit, predicted):
    def read(path):
        return json.loads(subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT))
    top = read('research/byte-windows.json')
    windows = top['windows'] + [w for shard in top['shards'] for w in read(shard)['windows']]
    rows = sorted((w['start'], DEP if w.get('dependency') else w['component'], w['evidence'].split('/')[2])
                  for w in windows if w['start'] in predicted and w.get('comparison_mode') != 'extent-mismatch')
    LATER.write_text('start_va\treviewed_as\tpacket\n' + ''.join(f'{s:#x}\t{o}\t{p}\n' for s, o, p in rows))


def reviewed():
    rows = [line.split('\t') for line in LATER.read_text().splitlines()[1:]]
    return {int(s, 16): (owner, packet) for s, owner, packet in rows}


def located():
    """{function: components of its first-party Locations, or ['dependency'] if it has only others}."""
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    image, _, rows = own.graph(8)
    places = image.locations()
    result = {}
    for start, _, _, refs, _ in rows:
        files = {places[r] for r in refs if r in places}
        if files:
            result[start] = sorted({own.component(f, components) for f in files} - {None}) or [DEP]
    return result


def score(predicted, truth):
    table = {}
    for start, owners in truth.items():
        guess = predicted.get(start)
        if guess is None:
            continue
        row = 'mixed' if guess == 'mixed' else DEP if guess == DEP else 'foundation' if guess == 'foundation' else 'other component'
        outcome = ('correct' if owners == [guess] else 'several components' if len(owners) > 1 else
                   DEP if owners == [DEP] else 'first-party' if row in ('mixed', DEP) else 'another component')
        table.setdefault(row, collections.Counter())[outcome] += 1
    return {k: dict(sorted(v.items())) for k, v in sorted(table.items())}


def build(predicted, later, places):
    wrong = collections.Counter(p for s, (o, p) in later.items() if predicted[s] == DEP and o != DEP)
    only = collections.defaultdict(collections.Counter)
    for start, (owner, _) in later.items():
        if places.get(start) == [DEP]:
            guess = predicted[start]
            only[guess if guess in ('mixed', DEP) else 'component'][DEP if owner == DEP else 'first-party'] += 1
    kinds = collections.Counter(p if p in ('mixed', DEP) else 'component' for p in predicted.values())
    return {'target_sha256': own.SHA, 'ledger_predictions': dict(sorted(kinds.items())),
            'reviewed_later': len(later),
            'forward': score(predicted, {s: [o] for s, (o, _) in later.items()}),
            'locations': score(predicted, {s: o for s, o in places.items() if o != [DEP]}),
            'library_only_locations_reviewed_later': {k: dict(sorted(v.items())) for k, v in sorted(only.items())},
            'first_party_called_dependency_by_packet': dict(wrong.most_common(3))}


def readme_rows(records):
    for check in ('forward', 'locations'):
        for row, v in records[check].items():
            if check == 'locations' and row == DEP:
                continue  # this check holds first-party functions only
            total = sum(v.values())
            good = v.get('correct', 0)
            cell = '-' if row == 'mixed' else f'{good:,} ({100 * good / total:.0f}%)'
            yield f'| {check} | {row} | {total:,} | {cell} |'


def check(records, live, readme):
    if records != live:
        raise ValueError('records.json differs from the recomputed counts')
    for row in readme_rows(records):
        if row not in readme:
            raise ValueError(f'README lacks row: {row}')


def main():
    predicted = predictions()
    if sys.argv[1:2] == ['--write']:
        freeze(sys.argv[2], predicted)
    later, places = reviewed(), located()
    live = build(predicted, later, places)
    path = PACKET / 'records.json'
    if sys.argv[1:2] == ['--write']:
        path.write_text(json.dumps(live, indent=1, sort_keys=True) + '\n')
        print('\n'.join(readme_rows(live)))
        return
    records, readme = json.loads(path.read_text()), (PACKET / 'README.md').read_text()
    check(records, live, readme)
    start = next(s for s, (o, _) in later.items() if predicted[s] == o != DEP)
    dropped = dict(later)
    del dropped[start]
    trials = [(records, build({**predicted, start: 'mixed'}, later, places), readme),
              (records, build(predicted, {**later, start: (DEP, 'x')}, places), readme),
              (records, build(predicted, dropped, places), readme),
              (records, live, readme.replace('| forward | dependency |', '| forward | other |'))]
    rejected = 0
    for trial in trials:
        try:
            check(*trial)
        except ValueError:
            rejected += 1
    if rejected != len(trials):
        raise SystemExit(f'only {rejected}/{len(trials)} negative controls rejected')
    print(f'Verified {len(predicted)} ledger rows against {len(later)} later reviews and the target Locations.')
    print(f'Negative controls rejected ({rejected}/{len(trials)}).')


if __name__ == '__main__':
    main()
