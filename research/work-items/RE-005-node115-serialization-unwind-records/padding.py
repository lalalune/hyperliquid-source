#!/usr/bin/env python3
"""Which side of the 22 'padding' unwind rows carries the end-of-object padding (RE-005, #3929).

  padding.py           print one row per padding codec and compare with padding.tsv
  padding.py --write   rewrite padding.tsv

For every codec that results.tsv calls 'padding' it checks, from records.json and node #115 only:
  - the compiled call frame program is the #115 program plus four DW_CFA_nop bytes, and every other
    field (range, CIE, personality, LSDA table, call sites) is equal;
  - the #115 FDE has no end-of-object padding, and how many FDEs follow it in .eh_frame before the
    first FDE that has it (the end of that #115 object).
The binary is parsed, never executed.
"""
import csv
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(PACKET))
import unwind_compare_115 as uc  # noqa: E402
import unwind  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

HEAD = ['start', 'bytes', 'compiled_cfa', 'target_cfa', 'compiled_padded', 'other_fields_equal',
        'next_fde_start', 'fdes_after_in_object']


def rows():
    import json
    target = uc.load_target()
    _, fdes = eh_frame_records((ROOT / uc.TARGET).read_bytes())
    where = {f['start']: i for i, f in enumerate(fdes)}
    records = json.loads((PACKET / 'records.json').read_text())

    def padded(cfa):
        return uc.trimmed(cfa) != cfa

    out = []
    for r in csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t'):
        if r['result'] != 'padding':
            continue
        start = int(r['start'], 16)
        have, frame = unwind.decode(records[r['start']]), target.frame(start)
        i = j = where[start]
        while not padded(target.frame(fdes[j]['start'])['cfa']):
            j += 1
        rest = [f for f in uc.FIELDS if f != 'cfa' and have[f] != frame[f]]
        out.append(dict(start=r['start'], bytes=r['bytes'], compiled_cfa=len(have['cfa']),
                        target_cfa=len(frame['cfa']),
                        compiled_padded=int(padded(have['cfa']) and uc.trimmed(have['cfa']) == frame['cfa']),
                        other_fields_equal=int(not rest), next_fde_start=hex(fdes[i + 1]['start']),
                        fdes_after_in_object=j - i))
    return out


def main(argv):
    got = [{k: str(v) for k, v in r.items()} for r in rows()]
    path = PACKET / 'padding.tsv'
    if '--write' in argv:
        with path.open('w', newline='') as f:
            w = csv.DictWriter(f, HEAD, delimiter='\t', lineterminator='\n')
            w.writeheader()
            w.writerows(got)
    for r in got:
        print('\t'.join(r[k] for k in HEAD))
    want = list(csv.DictReader(path.open(), delimiter='\t'))
    both = sum(r['compiled_padded'] == '1' and r['other_fields_equal'] == '1' for r in got)
    after = [int(r['fdes_after_in_object']) for r in got]
    print('padding rows: %d; compiled side padded with all other fields equal: %d; '
          '#115 FDE not last in its object: %d (FDEs after it in the object: min %s, max %s)'
          % (len(got), both, sum(a > 0 for a in after), min(after, default='-'), max(after, default='-')))
    bad = got != want or both != len(got) or min(after, default=1) < 1
    rows_all = list(csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t'))
    pick = got[0]['start'] if got else rows_all[0]['start']
    got = got or [dict(start=pick)]
    first = uc.load_target().frame(int(got[0]['start'], 16))['cfa']
    caught = uc.trimmed(first + bytes(4)) == first and uc.trimmed(first) == first
    print('control: the #115 program of %s with four DW_CFA_nop bytes appended is %s'
          % (got[0]['start'], 'judged padded' if caught else 'MISSED'))
    bad = bad or not caught
    print('padding.tsv: %s' % ('agrees' if not bad else 'DISAGREES'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
