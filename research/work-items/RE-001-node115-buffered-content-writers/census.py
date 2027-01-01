#!/usr/bin/env python3
"""Compare this packet's compiled bodies with functions.tsv, using the checks of RE-002-node115-serde-family-b.

census.py --write DIR,DIR | --register | --verify [DIR,DIR]   (see that packet's census.py)
"""
import argparse, importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('family_b_census', HERE.parent / 'RE-002-node115-serde-family-b/census.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
c.HERE, c.CRATE, c.PREFIX = HERE, 'content_writer', 'buffered-content-'
c.SHARD = 'research/byte-windows/buffered-content-writers.json'

if __name__ == '__main__':
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--write')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', nargs='?', const='')
    a = p.parse_args()
    if a.write:
        c.write(a.write)
    if a.register:
        c.register()
    if a.verify is not None:
        c.verify(a.verify)
