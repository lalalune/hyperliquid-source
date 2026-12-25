#!/usr/bin/env python3
"""RE-002 #11364: the records that differ from the node only in padding, explained by the place in the object.

The committed ledgers keep a hash of each compiled record. For every record with the result `padding` this script takes
the node's record, adds or removes four DW_CFA_nop bytes at the end of the program, and hashes it again. If the hash is
the compiled one, the records have the same program, CIE content, personality and table, and differ in these four bytes.

LLVM and GNU as round only the last FDE of an object to eight bytes (RE-002-i11364-fde-object-boundaries). So
  +4   the function is the last record of its object in the rebuild, but not in the node: the node must not have the mark
  -4   it is the last record of its object in the node, and must be one of the 457 marked records there

  position.py               check position.tsv
  position.py --write       write it for the checkout
  position.py --self-test   other changes to the record must not give the compiled hash
"""
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

BOUNDARIES = ROOT / 'research/work-items/RE-002-i11364-fde-object-boundaries/boundaries.tsv'
HEADER = 'start\tnops_of_rebuild\tmarked_in_node\tcompiled_record'
NOPS = bytes(4)


def changed(frame, nops):
    """Hash of the record with four bytes more or fewer at the end of the program; None if it has no such padding."""
    cfa = frame['cfa']
    if nops < 0 and not cfa.endswith(NOPS):
        return None
    return registry.frame_digest(dict(frame, cfa=cfa + NOPS if nops > 0 else cfa[:-4]))


def positions(target, ledger):
    head, *lines = [line.split('\t') for line in BOUNDARIES.read_text().splitlines()]
    marked = {int(line[head.index('start')], 16) for line in lines}
    unwind.require(len(marked) == 457, 'marked records')
    rows = []
    for start in sorted(s for s, v in ledger.items() if v['result'] == 'padding'):
        record = ledger[start]['record']
        found = [nops for nops in (4, -4) if changed(target.frame(start), nops) == record]
        unwind.require(len(found) == 1, f'{start:#x}: not explained by four bytes of padding')
        unwind.require((found[0] < 0) == (start in marked), f'{start:#x}: the mark in the node contradicts the padding')
        rows.append((start, found[0], start in marked, record))
    return rows


def self_test(target, ledger, rows):
    start, nops, _, record = next(r for r in rows if r[1] > 0 and target.frame(r[0])['lsda'])
    frame = target.frame(start)
    program, table = bytearray(frame['cfa']), bytearray(frame['lsda'])
    program[1 + program[0]] ^= 1
    table[-1] ^= 1
    cases = {'unchanged record': registry.frame_digest(frame),
             'eight bytes of padding': registry.frame_digest(dict(frame, cfa=frame['cfa'] + 2 * NOPS)),
             'first instruction changed': changed(dict(frame, cfa=bytes(program)), nops),
             'last table byte changed': changed(dict(frame, lsda=bytes(table)), nops)}
    for name, got in cases.items():
        unwind.require(got != record, f'control accepted: {name}')
        print(f'control: {name}: rejected')
    swapped = {start: dict(ledger[start], record=changed(frame, 4)[::-1])}
    try:
        positions(target, swapped)
    except ValueError:
        return print('control: compiled hash of another record: rejected')
    raise ValueError('control accepted: compiled hash of another record')


def main():
    target = unwind.load_target()
    ledger = registry.import_ledgers(target, ROOT)
    rows = positions(target, ledger)
    if '--self-test' in sys.argv:
        return self_test(target, ledger, rows)
    text = '\n'.join([HEADER, *(f'{s:x}\t{n:+d}\t{"yes" if m else "no"}\t{r}' for s, n, m, r in rows)]) + '\n'
    if '--write' in sys.argv:
        (HERE / 'position.tsv').write_text(text)
    old, new = set((HERE / 'position.tsv').read_text().splitlines()[1:]), set(text.splitlines()[1:])
    count = Counter((n, m) for _, n, m, _ in rows)
    print(f'{len(rows)} records differ only in padding: {count[4, False]} are last in the object of the rebuild only, '
          f'{count[-4, True]} in the node only; {count[4, True] + count[-4, False]} contradictions')
    if old != new:
        print(f'the ledgers have moved on: {len(old - new)} rows have another result by now, {len(new - old)} are new')
    return None


if __name__ == '__main__':
    main()
