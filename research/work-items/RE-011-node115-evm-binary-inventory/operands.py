#!/usr/bin/env python3
"""What does the compiled object behind each counted evm window hold at every data operand, compared with #115? See README.md.

  operands.py --write    evidence.json.xz, findings.tsv.xz, notable.tsv, reuse.tsv, counts.json; and placed.tsv (loads the whole registry)
  operands.py --check    judge the stored compiled contents against #115 again, compare every class, run the controls

The method and all code are those of RE-001-node115-five-operand-audit, imported unchanged; only the component and its function list differ. New code, MIT.
"""
import csv, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-five-operand-audit'))
import audit, origin, records, reuse  # noqa: E402,E401

sys.path.insert(1, str(HERE))
import fields  # noqa: E402


def owned():
    with (HERE / 'inventory.tsv').open() as f:
        return {int(r['start'], 16): 'evm' for r in csv.DictReader(f, delimiter='\t') if r['decision'] == 'evm' or r['decision'] == 'undecided' and r['owner_on_main'] == 'evm'}


def main():
    origin.COMP = audit.COMP = ('evm',)
    origin.owned = owned
    audit.__file__ = str(HERE / 'operands.py')
    if sys.argv[1:] == ['--write']:
        rows = origin.rows

        def only():
            """An evm row that the list does not count is left out."""
            keep = owned()
            wins, slim = rows()
            return [w for w in wins if w['start'] in keep], slim
        origin.rows = audit.rows = records.rows = reuse.rows = only
        audit.collect(pack=HERE)
        fields.placed().collect(audit.E, origin.F, sorted(only()[0], key=lambda w: w['start']))
    elif sys.argv[1:] == ['--check']:
        fields.placed().check(audit.E)
        audit.check()
        reuse.check(HERE / 'reuse.tsv')
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main()
