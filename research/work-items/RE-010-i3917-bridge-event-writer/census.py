#!/usr/bin/env python3
"""census.py of RE-010-alt-trading-state-json-decoders (operand checks, registration) run on the event writer.

Only `Event`'s own `Serialize` implementation is selected, and only when all eight variant names are among its equal
constants. census.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
"""
import argparse, importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('event_writer_census', HERE.parent / 'RE-010-alt-trading-state-json-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE


def attribution(symbol, plan, text):
    for item in plan['records']:
        if symbol.startswith(f"<{item['type']} as serde_core::ser::Serialize>::serialize::<") \
                and all(any(x.startswith(n.encode()) for x in text) for n in item['names']):
            return item['component'], None
    return None, None


census.attribution = attribution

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
