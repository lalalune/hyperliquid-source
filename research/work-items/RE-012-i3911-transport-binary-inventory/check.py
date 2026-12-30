"""Checks behind `decide.py --check`. Every control changes one input and must change the answer."""
import collections, copy, sys

import decide, features, rules, scan
from decide import HERE, ROOT, UNITS

sys.path.insert(0, str(ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def decisions(b, owners, review):
    return [{k: str(v) for k, v in r.items()} for r in decide.Decider(b, decide.Owners(owners, strict=True), review).rows()]


def run(b, review):
    from elfown import Elf
    saved = decide.load_table()
    owners = decide.recorded(saved)
    other = Elf(str(scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the separate .eh_frame reader of the fees review' % len(b.rows))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')
    binary = lambda rows: [{k: r[k] for k in decide.COLUMNS[:-2]} for r in rows]  # noqa: E731
    fresh = decisions(b, owners, review)
    need(binary(fresh) == binary(saved), '%d decisions are reproduced from the binary, review.tsv and the recorded owners' % len(saved))
    need(decide.to_match(saved) == (HERE / 'to_match.tsv').read_text(encoding="utf-8"), 'to_match.tsv follows from the table')
    need(decide.dump(decide.summary(saved, decide.open_callees(b, saved))) == (HERE / 'summary.json').read_text(encoding="utf-8"), 'summary.json follows from the table')
    counted = {int(r['start'], 16) for r in saved if r['counted'] == 'yes'}
    listed = {int(r['start'], 16) for r in saved}
    # What the texts say about the binary
    net = {a for a in b.starts if any(x[0].startswith('net_utils/') for x in b.locations[a])}
    need(net <= listed, 'all %d functions with a net_utils Location are in the table' % len(net))
    bare = [a for a in net - counted if not any(x[0].startswith(('node/', 'l1/')) for x in b.first_party(a))]
    need([hex(a) for a in bare] == ['0x5649680'], '%d of them are not counted; all but 0x5649680 also hold a Location of node or l1' % len(net - counted))
    for lo, hi in UNITS:
        run_ = [a for a in b.starts if lo <= a <= hi]
        need(not any(x for a in run_ for x in b.first_party(a) if not x[0].startswith(('net_utils/', 'base/'))) and
             any(a in net for a in run_), 'run %#x..%#x: %d functions, Locations of net_utils and base only' % (lo, hi, len(run_)))
        need(not any({'NodeIp', 'TcpGreeting'} & set(b.names[a]) for a in run_), '  and no NodeIp or TcpGreeting name in it')
    copies = collections.Counter(r.twin for r in b.rows)
    need(copies[b.row[0x2600090].twin] == 87, 'the length-limited Debug adapter 0x2600090 has 87 copies')
    need(b.callees[0x2ca4090] <= b.callees[0x2c8a330] and len(b.callees[0x2ca4090]) == 10, 'the 10 callees of 0x2ca4090 are callees of the exchange 0x2c8a330')
    need(b.taken[0x4783530] == {0x4784130} and not b.callers[0x4783530] and 0x4783530 not in b.slots, 'only 0x4784130 refers to 0x4783530')
    need(b.callers[0x480c6f0] == {0x4bd33e0} and b.callers[0x47613c0] == {0x4761430, 0x4761d30}, 'callers of the AlertConfig functions 0x480c6f0 and 0x47613c0')
    need(b.callers[0x53caf10] == {0x5075db0} and b.callers[0x5075db0] == {0x4d6d5c0}, 'the one path up from 0x53caf10')
    # Corruption controls
    reg = {**owners}
    broken = copy.copy(b)
    broken.locations = {**b.locations, 0x2b698f0: ()}
    row = lambda rows, a: next((r for r in rows if r['start'] == '%#x' % a), None)  # noqa: E731
    need(row(decisions(broken, reg, review), 0x2b698f0)['basis'] != 'location', 'control: without its Location 0x2b698f0 loses that basis')
    less = {k: v for k, v in review.items() if k != 0x480c6f0}
    old = {**reg, 0x480c6f0: ('foundation', 'vendored-crates')}  # the owner it had when this list was made
    need(row(decisions(b, old, review), 0x480c6f0)['counted'] == 'yes' and row(decisions(b, old, less), 0x480c6f0)['counted'] == 'no',
         'control: under its old owner and without its review line 0x480c6f0 is not counted')
    moved = {**reg, 0x4783f20: ('foundation', '')}
    need(row(decisions(b, moved, review), 0x4783f20)['decision'] == 'other:foundation', 'control: another registry owner changes the row')
    broken = copy.copy(b)
    broken.callers = collections.defaultdict(set, {**b.callers, 0x4781450: b.callers[0x4781450] | {0x2ad7140}, 0x4f152a0: set()})
    need(binary(decisions(broken, reg, review)) != binary(saved), 'control: changed call edges change the table')
    bad = [dict(r) for r in saved]
    bad[0]['bytes'] = '1'
    need(binary(fresh) != binary(bad), 'control: a changed size is noticed')
    need(binary(fresh) != binary(saved[1:]), 'control: a missing row is noticed')
    try:
        decisions(b, {k: v for k, v in owners.items() if k != 0x476b250}, review)
        lost = False
    except KeyError:
        lost = True
    need(lost, 'control: a missing recorded owner is an error')
    # The registry moves on; that is reported, not a failure
    now = decide.registry()
    comparer, changed, state = decide.Comparer(b.end, b.image), [], []
    for r in saved:
        w = now.get(int(r['start'], 16))
        if ((w['component'], w.get('dependency') or '') if w else ('', '')) != (r['owner'], r['dependency']):
            changed.append(r['start'])
        if r['counted'] == 'yes' and (comparer.state(w) if w else 'no window') != r['compare']:
            state.append(r['start'])
    late = [a for a, w in now.items() if w['component'] == decide.COMPONENT and not w.get('dependency') and a not in counted]
    print('note  registry now: %d owners changed %s; %d compare states of counted functions changed %s; %d new transport windows not in the list %s' % (
        len(changed), ' '.join(changed[:9]), len(state), ' '.join(state[:9]), len(late), ' '.join(map(hex, late[:9]))))
