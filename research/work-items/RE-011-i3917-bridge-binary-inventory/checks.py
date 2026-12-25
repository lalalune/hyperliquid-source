"""Checks behind `inventory.py --check`. Every control changes one input and must change the answer."""
import copy, json, sys

import inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def main():
    b = I.features.Binary()
    sys.path.insert(0, str(I.ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')

    saved = I.read('inventory.tsv')
    owners = {int(r['start'], 16): (r['owner_on_main'], r['label_on_main']) for r in saved if r['owner_on_main']}
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table()
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    lone = summary.pop('users_without_a_registered_window')
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the counted functions that are not raw-equal, largest first')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    need(all(a in rows for a in d.hand), 'every hand decision is in the table')
    need(all(d.paths(a)[0] != 'bridge' for a, r in rows.items() if r['owner_on_main'] == 'bridge' and not I.counted(r)),
         'no function that leaves the count is reached from the bridge alone')
    need(all(int(x, 16) in b.end and int(x, 16) not in owners for x in lone), '%d users of counted functions had no registered window' % len(lone))

    twin = lambda a: b.row[a].twin  # noqa: E731
    step = {twin(x) for x in b.callees[I.STEP]}
    for t, start in I.TWINS.items():
        theirs = {x for x in b.callees[t] if b.size[x] >= 64}
        shared = [x for x in theirs if twin(x) in step]
        need(len(shared) == 8 and len(theirs) == 9, '%#x calls copies of %d of the %d functions (64 bytes or more) that %#x calls' % (I.STEP, len(shared), len(theirs), t))
        need(b.callers[t] == {start}, '%#x is called by %#x only' % (t, start))
    need(b.callers[I.STEP] == {0x2bdf8f0}, '%#x is called by 0x2bdf8f0 only' % I.STEP)

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == 'bridge' and not e.core(a)]
    need(len(lost) > 60, 'control: without derive texts %d readers of bridge types are no longer bridge functions' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(0x5afedf0), 'control: without Locations 0x5afedf0 is not a bridge function')
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[0x2921010] = b.callers[0x2921010] | {0x3c1ba40}
    e = I.Decider(broken, owners)
    try:
        e.decide(0x2921010)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('0x2921010' in str(x), 'control: a caller from another component makes a hand decision fail: ' + str(x))
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not I.Decider(broken, owners).field(0x293e600) and d.field(0x293e600), 'control: without the key literal 0x293e600 is not a Bridge2 field writer')
    changed = [dict(r) for r in saved]
    changed[next(i for i, r in enumerate(changed) if I.counted(r))]['decision'] = 'library'
    need(I.summarize(changed) != summary and I.still_open(changed[1:]) != '', 'control: one changed decision changes the count')
    need([r for r in now if r[0] != '0x2922b10'] != keep, 'control: a dropped row is noticed')

    live = I.registry()
    moved = [a for a, r in rows.items() if (live.get(a, ('', '', 'none'))[0], live.get(a, ('', '', 'none'))[2]) != (r['owner_on_main'], r['compare_state'])]
    print('info  the registry of this checkout differs from the recorded owner or state for %d functions%s' % (len(moved), ': ' + ' '.join('%#x' % a for a in moved[:20]) if moved else ''))
