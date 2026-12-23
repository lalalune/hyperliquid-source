#!/usr/bin/env python3
"""census_str.py of RE-008-alt-bridge-records (operand checks, attribution, registration) run on this packet.

census.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
"""
import argparse, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-bridge-records'))
from census_str import census  # noqa: E402

census.HERE = HERE

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
