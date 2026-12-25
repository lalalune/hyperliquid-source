"""Checks behind `inventory.py --check`. Every control changes one input and must change the answer."""
import copy, sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
sys.path.insert(0, str(ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
OWN = ('location', 'type', 'anchor', 'type-name')  # bases that never look at the registry owner


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what)
    if not ok:
        raise SystemExit(1)


def run(inv, b, reg, landed, types):
    from elfown import Elf
    other = Elf(str(inv.scan.TARGET))
    theirs = sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text')
    need(theirs == [(r.start, r.end) for r in b.rows], '%d function extents equal the independent .eh_frame reader of the fees review' % len(theirs))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')
    d = inv.Decide(b, reg, landed, types)
    out = d.run()
    rows = inv.table(b, reg, out)
    for name, text in inv.files(rows, d):
        need((inv.HERE / name).read_text() == text, name + ' is reproduced from the binary and the stored registry columns')
    count = {a for a, r in out.items() if r[1]}
    need(all(r[11] != 'extent-differs' for r in rows if r[4] == 'yes'), 'every counted window equals its FDE extent')
    need(all(a in count for a, r in reg.items() if r[:2] == (inv.ME, '') and a in b.end), 'no function registered here is dropped from the count')

    # The list does not come from the registry
    blind = inv.Decide(b, {}, {}, types).run()
    lost = [a for a, r in out.items() if r[1] and r[0] == inv.ME and r[2] in OWN and not (a in blind and blind[a][1])]
    names = [a for a in lost if out[a][2] == 'type-name']
    need(len(lost) == len(names), 'with an empty registry every function counted by location, type or anchor is still counted (%d)'
         % sum(r[1] and r[0] == inv.ME and r[2] in OWN[:3] for r in out.values()))
    print('note  with an empty registry %d functions are counted; %d that pass a bare type name need a registered twin of the same names'
          % (sum(r[1] for r in blind.values()), len(names)))

    # Corruption controls
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    bad = inv.Decide(broken, {}, {}, types).run()
    need(not any(r[2] == 'location' for r in bad.values()) and not bad.get(0x28cd7a0, ('', False))[1], 'control: without Locations the vote_global body 0x28cd7a0 is not counted')
    broken = copy.copy(b)
    broken.types = {a: () if a == 0x20f00b0 else v for a, v in b.types.items()}
    need(inv.Decide(broken, reg, landed, types).run()[0x20f00b0][2] != 'type', 'control: without its derive text 0x20f00b0 is not counted by type')
    moved = {**types, 'SetBole': ('risk', 'reviewed')}
    mine = [a for a in out if out[a][2] == 'type' and d.types[a] == {'SetBole'} and a in reg]
    before = {**reg, **{a: reg[a]._replace(component='foundation', dependency='vendored-crates') for a in mine}}  # their owner before RE-001-node115-four-list-owner-moves
    good, bad = inv.Decide(b, before, landed, types).run(), inv.Decide(b, before, landed, moved).run()
    need(mine and all(good[a][1] and bad[a][0] == 'other:risk' and not bad[a][1] for a in mine), 'control: with SetBole given to risk its %d functions, registered as library code, leave the count' % len(mine))
    visit = min(a for a in out if out[a][1] and not d.types.get(a) and (d.visitor(a) or '').startswith('compares the field'))
    foreign = min(a for a, t in d.types.items() if t == {'Bridge2'})
    broken = copy.copy(b)
    broken.callers = type(b.callers)(set, dict(b.callers))
    broken.callers[visit] = b.callers[visit] | {foreign}
    need(inv.Decide(broken, reg, landed, types).visitor(visit) is None, 'control: with one more caller, a Bridge2 decoder, %#x is no visitor of an action' % visit)
    row = list(rows[0])
    row[2] = '1'
    need(inv.dump([tuple(row)] + rows[1:]) != (inv.HERE / 'action-wire.tsv').read_text(), 'control: a changed size in the table is noticed')
    s = inv.summary(rows, d)
    print('count', s['total_function_windows'], 'raw-equal', s['raw_equal_bodies'], 'equal outside fields', s['normalized_only_bodies'], 'not matched', s['not_matched'])
