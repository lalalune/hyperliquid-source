#!/usr/bin/env python3
"""Run the RE-008-alt-state-decoders census on this packet.

The generic code of the harness is compiled in its binary crate, so the objects have another name than in that packet.
  compare.py --write OBJDIR              select uncovered windows, write census.json and bodies.bin
  compare.py --verify [--rebuild OBJDIR] recheck the saved rows, optionally against fresh objects
"""
import argparse, glob, importlib.util
from pathlib import Path

PACKET = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', PACKET.parent / 'RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = PACKET
census.objects = lambda objdir, crate: [Path(p) for p in sorted(glob.glob(f'{objdir}/{crate}_bin-*.{crate}_bin.*-cgu.*.rcgu.o'))]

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
