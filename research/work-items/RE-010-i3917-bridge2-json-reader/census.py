#!/usr/bin/env python3
"""census.py of RE-010-alt-trading-state-json-decoders (operand checks, attribution, registration) run on this packet.

A `PhantomData<T>` seed that has `T`'s reader inlined is attributed like `T`'s reader: the same name test applies.
census.py --write OBJDIR,OBJDIR | --register | --verify [--rebuild OBJDIR,OBJDIR]
"""
import argparse, importlib.util, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('alt_json_census', HERE.parent / 'RE-010-alt-trading-state-json-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
attribution = census.attribution


def seed_attribution(symbol, plan, text):
    m = re.match(r'<core::marker::PhantomData<([A-Za-z0-9_:]+)<.*> as serde_core::de::DeserializeSeed>::deserialize::<', symbol)
    return attribution(f'<{m.group(1)} as serde_core::de::Deserialize>::deserialize' if m else symbol, plan, text)


census.attribution = seed_attribution

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIRS')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIRS')
    a = p.parse_args()
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
