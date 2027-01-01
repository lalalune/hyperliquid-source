#!/usr/bin/env python3
"""Join the owned functions with the operand audit RE-001-node115-five-operand-audit. See README.md.

  operands.py --write    operands.tsv and operands.json
  operands.py --check    join again and compare; one control

A raw-equal window says nothing about the contents that its operands reach: relocation fields are filled with the target's destination. The audit compares the
contents. Open are fields that differ, that have only a placeholder, or whose content no packet recorded, and every data field of an owned function that the audit
does not cover (registered later, or no window)."""
import collections, csv, json, lzma, sys

import inventory as I, measure as M

AUDIT = I.ITEMS / 'RE-001-node115-five-operand-audit/findings.tsv.xz'
CLASS = {'equal': 'equal', 'only a path or line difference': 'path_or_line', 'differs': 'differs', 'never compiled': 'placeholder', 'not recorded in the evidence': 'unrecorded'}
OPEN = ('differs', 'placeholder', 'unrecorded', 'not_audited')
COLUMNS = ['start', 'bytes', 'equal', 'path_or_line', *OPEN, 'open', 'first_open_fields']


def make(b):
    seen = collections.defaultdict(list)
    with lzma.open(AUDIT, 'rt') as f:
        for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            row = (CLASS[r['class']], r['field'])
            if row not in seen[int(r['window'], 16)]:
                seen[int(r['window'], 16)].append(row)
    out = []
    for a in M.owned():
        got = seen.get(a)
        if got is None:
            got = [('not_audited', '%#x' % to) for kind, to, _ in M.decode(b, a) if kind == 'address' and any(b.image.inside(s, to, 1) for s in M.PARTS)]
        n = collections.Counter(k for k, _ in got)
        left = sorted(((OPEN.index(k), k, f) for k, f in got if k in OPEN))
        out.append(['%#x' % a, str(b.size[a]), str(n['equal']), str(n['path_or_line']), *(str(n[k]) for k in OPEN), str(len(left)), ' '.join('%s:%s' % x[1:] for x in left[:4])])
    return out


def total(rows):
    add = lambda i: sum(int(r[i]) for r in rows)  # noqa: E731
    return {'owned_functions': len(rows), 'fields': {c: add(i) for i, c in enumerate(COLUMNS[2:8], 2)}, 'open_fields': add(8), 'functions_with_an_open_field': sum(r[8] != '0' for r in rows),
            'functions_with_a_wrong_or_placeholder_field': [r[0] for r in rows if r[4] != '0' or r[5] != '0']}


if __name__ == '__main__':
    table = make(I.features.Binary())
    if sys.argv[1:] == ['--write']:
        (I.HERE / 'operands.tsv').write_text(I.text(COLUMNS, table))
        (I.HERE / 'operands.json').write_text(json.dumps(total(table), indent=2) + '\n')
        print(json.dumps(total(table), indent=2)[:900])
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.need(I.text(COLUMNS, table) == (I.HERE / 'operands.tsv').read_text(), 'operands.tsv: %d owned functions joined with the operand audit' % len(table))
        checks.need(total(table) == json.loads((I.HERE / 'operands.json').read_text()), 'operands.json follows from operands.tsv')
        checks.need(total(table[1:]) != total(table), 'control: one missing function changes the totals')
    else:
        raise SystemExit(__doc__)
