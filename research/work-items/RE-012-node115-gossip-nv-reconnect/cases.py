"""Run the greeting-to-disconnect trace on the previous binary-backed bodies."""
from collections import Counter
import sys
from worker import Worker, HERE, load_image
from streams import variants, wire

BASE = HERE.parent / 'RE-012-node115-gossip-nv-bootstrap'


def tables(run, write=False):
    rows = ['case\tclosed\tfixed\ttimer_pending\texit\tqueries\twakes\tpublished\tretained\tlast\tevents\n']
    counts = Counter()
    bodies = (BASE / 'bodies.tsv').read_text().splitlines()
    source = (BASE / 'decisions.tsv').read_text().splitlines()[1:]
    for i, (case, line) in enumerate(zip(variants(), source, strict=True)):
        body, start, pending, replies, owner, stop, result, *_ = line.split('\t')
        if pending != '0' or result in ('request', 'span'):
            continue
        if owner not in ('present', '0') and len(case['rows']) != 1:
            continue
        assert wire(case['rows']).hex() == bodies[int(body)]
        # No prior transactions on this channel. Include cases whose
        # original cache was warm, preserving the exact supplied header.
        if owner != 'present':
            case['owner'] = '0'
        fixed = i % 2
        waits = (i // 2) % 4
        closed = result.split(':')[0] in ('missing', 'old', 'live') or i % 5 == 3
        try:
            obs = run.trace_case(case, fixed, waits, closed)
        except Exception:
            print('input', i, line[:110], run.events[-12:])
            raise
        if not closed and waits and obs[0] != 'stop':
            assert 'accepted' in run.events
            counts['during_timer'] += 1
        counts[obs[0]] += 1
        counts['tag' + str(run.tag)] += 1
        counts['wakes'] += obs[2]
        counts['timer_suspensions'] += run.events.count('state7')
        rows.append('\t'.join(map(str, (i, int(closed), fixed, waits, *obs))) + '\n')
    path = HERE / 'decisions.tsv'
    text = ''.join(rows)
    if write:
        path.write_text(text)
    assert path.read_text() == text
    return dict(cases=len(rows)-1, **counts)


if __name__ == '__main__':
    print(tables(Worker(load_image()), sys.argv[1:] == ['--write']))
