#!/usr/bin/env python3
"""Which functions of the whole binary read or write the short key sets on which 45 probable rows rest? See README.md, "What the short names prove".

  short_keys.py --write    short-keys.tsv
  short_keys.py --check    search again and compare (some minutes)

`holds`: the function stores or passes all names of the set and no other one-letter name, as a writer does and as a reader does for its error texts.
`compares`: it compares one byte of input with exactly these letters. Both also find functions with longer names of which only the first letters agree;
`other_names` shows some of them. A function with more than 20 names (the tables of all action tags) is left out.
The registry is not read. New code, MIT.
"""
import re
import sys

import inventory as I

SETS = {'CValidatorStake': 'e t', 'Delegation': 't w', 'UserState (CStaking)': 'b l', 'EpochDelegation': 'c e m', 'TotalWithdrawal': 'n wei'}
COMPARED = [bytes([m]) for m in (0x3c, *range(0xf8, 0x100))]  # the byte before the letter in `cmp al, letter` and `cmp reg, letter`
COLUMNS = ['type', 'keys', 'how', 'start', 'bytes', 'listed_in_keys.tsv', 'types_in_the_body', 'types_in_its_users', 'other_names']


def search(b):
    listed = {a: t for a, (t, how, _) in I.key_rows().items() if how in ('written', 'packed')}
    names = lambda a: ' '.join(sorted(b.types[a])) or '-'  # noqa: E731
    out = []
    for a in b.starts:
        if not 60 < b.size[a] < 8000:
            continue
        code, known = b.image.read('.text', a, b.size[a]), set(b.names[a])
        has = {k: v.split() for k, v in SETS.items()}
        packs = b'\xa3' in code and b'\xa1' in code and I.bodykeys.holds(b, a, 'packed', has['TotalWithdrawal'])
        writes = [k for k, v in has.items() if packs and k == 'TotalWithdrawal' or all(x in known or len(x) == 1 and b'\xa1' in code and x.encode() in code for x in v)]
        reads = [k for k, v in has.items() if k != 'TotalWithdrawal' and all(any(m + x.encode() in code for m in COMPARED) for x in v)]
        found = I.bodykeys.written(b, a) | known if writes else set()
        groups = I.bodykeys.letters(b, a) if reads else set()
        pieces = {x[0] for x in found if 1 < len(x) <= 8}  # a text is also found by its first letter
        other = {x for x in found if len(x) == 1 and x.islower()} - pieces
        for how, kinds in (('holds', [k for k in writes if packs and k == 'TotalWithdrawal' or set(has[k]) <= found and other <= set(has[k]) and len(found) <= 20]), ('compares', [k for k in reads if ''.join(has[k]) in groups])):
            for k in kinds:
                up = sorted({t for u in b.callers.get(a, set()) | b.taken.get(a, set()) for t in b.types[u]})
                out.append([k, SETS[k], how, '%#x' % a, str(b.size[a]), 'yes' if listed.get(a) == k else 'no', names(a), ' '.join(up) or '-', ' '.join(sorted(x for x in found if x not in has[k] and re.fullmatch(r'\w{2,30}', x))[:6]) or '-' if how == 'holds' else '-'])
    return sorted(out, key=lambda r: (list(SETS).index(r[0]), r[2], int(r[3], 16)))


def main():
    table = I.text(COLUMNS, search(I.features.Binary()))
    path = I.HERE / 'short-keys.tsv'
    if '--write' in sys.argv:
        path.write_text(table)
    elif path.read_text() != table:
        raise SystemExit('FAIL  short-keys.tsv is not what the binary gives')
    rows = I.read('short-keys.tsv')
    listed = {a for a, (t, how, _) in I.key_rows().items() if t in SETS and how in ('written', 'packed')}
    if listed != {int(r['start'], 16) for r in rows if r['listed_in_keys.tsv'] == 'yes'}:
        raise SystemExit('FAIL  a writer of keys.tsv was not found by its letters')
    print('ok    %d readers and writers of the five short key sets; all %d writers of keys.tsv are among them' % (len(rows), len(listed)))


if __name__ == '__main__':
    if sys.argv[1:] not in (['--write'], ['--check']):
        raise SystemExit(__doc__)
    main()
