#!/usr/bin/env python3
"""Select equal, unregistered data objects from the captures of run.py and write them as data windows.

The rules and the code are those of RE-002-node115-data-objects-rerun/register.py. Only the builds, the packet and the names
of the windows differ. builds.txt lists the captures in order; the first one that gives an object is its source.

  register.py            select and write records.json, data.bin and results.json
  register.py --shards   also write the data-window shards and pin the evidence
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun_register', HERE.parent / 'RE-002-node115-data-objects-rerun/register.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.NAME = HERE, HERE.name
rules.PREFIX, rules.TAIL = 'node115-dobj4-', '-data-objects-crate-builds.json'

if __name__ == '__main__':
    rules.main()
