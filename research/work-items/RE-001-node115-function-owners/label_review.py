#!/usr/bin/env python3
"""Write label-review.tsv: for each window of kind `label and component disagree` in proposed-moves.tsv, what its own code says.

code_evidence:
  own derive string           the function names the label's type in a serde derive string
  name table of the type      the function uses a field or variant name table that only the label's type uses
  names another type          the function names a type, but not the label's
  nothing in the code names a type
Only the first two are evidence from the binary. With `--check` the table is compared instead of written.
"""
import collections, csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import decode  # noqa: E402
import owners  # noqa: E402
from features import Features  # noqa: E402


def main():
    x = Features(decode.Image(), decode.load())
    rows = []
    for r in csv.DictReader((PACKET / 'proposed-moves.tsv').open(), delimiter='\t'):
        if r['kind'] != 'label and component disagree':
            continue
        a = int(r['start_va'], 16)
        m = owners.SUBJECT.search(r['label'])
        t = m[1] if m else ''
        tables = {x.table_type.get(p) for p in x.name_tables[a]} - {None}
        evidence = ('own derive string' if t in x.types[a] else 'name table of the type' if t in tables else
                    'names another type' if x.types[a] or tables else 'nothing in the code names a type')
        rows.append((r['start_va'], r['size'], r['window_id'], r['component'], r['proposed_owner'], t, evidence, '/'.join(sorted(x.types[a] | tables))))
    text = 'start_va\tsize\twindow_id\tcomponent\tproposed_owner\tlabel_type\tcode_evidence\ttypes_in_code\n' + ''.join('\t'.join(r) + '\n' for r in rows)
    if '--check' in sys.argv:
        if (PACKET / 'label-review.tsv').read_text(encoding="utf-8") != text:
            raise SystemExit('label-review.tsv: the rebuilt table differs')
    else:
        (PACKET / 'label-review.tsv').write_text(text, encoding="utf-8")
    for k, n in sorted(collections.Counter(r[6] for r in rows).items()):
        print(f'{n:5} {k}')


if __name__ == '__main__':
    main()
