#!/usr/bin/env python3
"""Data windows over the objects that the functions of the staking list of node #115 read and no window covered.

Selection and writing are those of RE-001-i3914-l1-shared-list-data/register.py, which uses the four rules of RE-002-node115-data-objects-rerun:
an object is kept only if its compiled bytes equal the node, its pointer slots are the node's, matched code reaches it, and no window holds a
byte of it. Of these, only objects that a function counted by inventory.tsv of RE-001-node115-staking-binary-inventory reads are written.

  register.py            select from the captures of recipes.py and write records.json, data.bin and results.json
  register.py --shards   also write the data-window shards; the index entry is made when they are landed
"""
import csv
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('list_register', HERE.parent / 'RE-001-i3914-l1-shared-list-data/register.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = base.rules.HERE = HERE
base.rules.NAME, base.rules.PREFIX, base.rules.TAIL = HERE.name, 'node115-staking-list-data-', '-staking-list-data.json'
LIST = HERE.parent / 'RE-001-node115-staking-binary-inventory/inventory.tsv'


def owned():
    with LIST.open(encoding='utf-8') as f:
        return {int(r['start'], 16) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)
                if r['decision'] == 'staking' or r['decision'] == 'undecided' and r['owner_on_main'] == 'staking'}


base.owned = owned

if __name__ == '__main__':
    base.main()
