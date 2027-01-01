"""Per-component identity-gate review for node #115: joins four committed inputs, adds nothing new.

Inputs (digests are recorded in review.json and checked by --verify):
  research/progress.json                                         gate flags, total_function_windows
  research/work-items/RE-001-node115-identity-readiness/readiness.json    ledger blockers
  research/work-items/RE-001-node115-rule-h-cgu-copy-split/split.json     rule (h) verdicts per component
  research/work-items/RE-001-node115-placed-source-census/census.json     placed/linked bodies per component

A component is listed as ready for an identity decision only when no input names a blocker:
total_function_windows declared, no readiness blocker, no rule (h) 'different' window, and no window
whose credit needs a placed or linked body without an unplaced fallback. Standard library only.

    python3 research/work-items/RE-001-node115-gate-review-s4/review.py [--out review.json | --verify]
"""
import hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
INPUTS = dict(progress='research/progress.json',
              readiness='research/work-items/RE-001-node115-identity-readiness/readiness.json',
              rule_h='research/work-items/RE-001-node115-rule-h-cgu-copy-split/split.json',
              placed='research/work-items/RE-001-node115-placed-source-census/census.json')


def load():
    raw = dict((k, (ROOT / v).read_bytes()) for k, v in INPUTS.items())
    return dict((k, json.loads(v)) for k, v in raw.items()), dict((INPUTS[k], hashlib.sha256(v).hexdigest()) for k, v in raw.items())


def build(doc):
    prog, ready, split, placed = doc['progress'], doc['readiness'], doc['rule_h'], doc['placed']
    rb = dict((c['component'], c['blocking']) for c in ready['components'])
    byc = split['summary']['by_component']
    rows = []
    for name, c in sorted(prog['components'].items()):
        h = byc.get(name, dict())
        pl = [placed['rows'].get('component:%s|%s' % (name, k), dict()) for k in ('placed', 'linked')]
        missing = [k for k in ('placed', 'linked') if 'component:%s|%s' % (name, k) not in placed['rows']]
        r = dict(component=name, gates=c['gates'], total_function_windows=c.get('total_function_windows'),
                 readiness_blockers=rb.get(name, ['not in readiness snapshot']),
                 rule_h_different=h.get('different', [0, 0]), rule_h_ambiguous=h.get('ambiguous', [0, 0]),
                 rule_h_copy_equivalent=h.get('copy-equivalent', [0, 0]),
                 placed_or_linked_bytes=sum(x.get('bytes', 0) for x in pl),
                 no_unplaced_fallback_bytes=sum(x.get('no_unplaced_fallback_bytes', 0) for x in pl))
        b = []
        if r['total_function_windows'] is None:
            b.append('total_function_windows is null')
        if missing:
            b.append('placed census missing: ' + ', '.join(missing))
        b += ['readiness: ' + x for x in r['readiness_blockers'] if x != 'total_function_windows is null']
        if r['rule_h_different'][0]:
            b.append('rule (h): %d windows / %d B reach different code or data' % tuple(r['rule_h_different']))
        if r['no_unplaced_fallback_bytes']:
            b.append('placed/linked credit without unplaced fallback: %d B' % r['no_unplaced_fallback_bytes'])
        r['blockers'] = b
        r['ready_for_identity_decision'] = not b
        rows.append(r)
    return rows


def table(rows):
    out = ['| component | identity | total_function_windows | rule (h) different | rule (h) ambiguous | no-fallback placed B | blockers | ready |',
           '|---|---|---|---:|---:|---:|---:|---|']
    for r in rows:
        out.append('| %s | %s | %s | %d / %d B | %d / %d B | %d | %d | %s |' % (
            r['component'], r['gates']['identity'], r['total_function_windows'], r['rule_h_different'][0], r['rule_h_different'][1],
            r['rule_h_ambiguous'][0], r['rule_h_ambiguous'][1], r['no_unplaced_fallback_bytes'], len(r['blockers']),
            'yes' if r['ready_for_identity_decision'] else 'no'))
    return chr(10).join(out)


def main():
    doc, digests = load()
    rows = build(doc)
    print(table(rows))
    print('ready for an identity decision: %d of %d' % (sum(r['ready_for_identity_decision'] for r in rows), len(rows)))
    if '--out' in sys.argv:
        Path(sys.argv[sys.argv.index('--out') + 1]).write_text(json.dumps(dict(inputs_sha256=digests, components=rows), indent=1, sort_keys=True) + chr(10))
    if '--verify' in sys.argv:
        rec = json.loads((HERE / 'review.json').read_text())
        same = rec['inputs_sha256'] == digests
        print('inputs unchanged since review.json:', same)
        if same:
            assert rec['components'] == rows, 'review.json does not match a rebuild from the pinned inputs'
            print('review.json reproduces from the pinned inputs')


if __name__ == '__main__':
    main()
