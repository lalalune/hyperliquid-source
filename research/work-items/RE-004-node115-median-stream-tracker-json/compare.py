#!/usr/bin/env python3
"""Run the RE-008-alt-state-decoders census on this packet.

The harness is one binary crate, so its objects have other names than in that packet, and the generic argument of the
record appears in the symbol. Only the reader of the record is selected; the other functions of the build are not reported.
  compare.py --write OBJDIR              write census.json and bodies.bin
  compare.py --verify [--rebuild OBJDIR] recheck the saved row, optionally against fresh objects
"""
import argparse, glob, importlib.util, json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', PACKET.parent / 'RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = PACKET
census.objects = lambda objdir, crate: [Path(p) for p in sorted(glob.glob(f'{objdir}/{crate}-*.rcgu.o')) if 'no-opt' not in p]


def attribution(symbol, plan, text):
    for item in plan['records']:
        if f"::{item['type']}<_> as serde_core::de::Deserialize>::deserialize::__Visitor<f64>" in symbol and 'deserialize_struct::<' in symbol \
                and any(n.encode() in x for n in item['names'] for x in text):
            return item['component'], None
    return None, None


census.attribution = attribution
if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        census.write(a.write)
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
