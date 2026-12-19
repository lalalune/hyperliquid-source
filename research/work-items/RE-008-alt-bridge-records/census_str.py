#!/usr/bin/env python3
"""census.py of RE-008-alt-state-decoders, plus one attribution source: &str operands.

A derived visit_seq names its record only through invalid_length(i, &"struct X with N elements"):
the reader loads a (pointer, length) pair from .data.rel.ro. census.py reads visitor vtables
there, not &str pairs, so this wrapper adds the target string behind each such pair to the
texts that attribution() searches. Selection, operand checks and verification are unchanged.

census_str.py --write OBJDIR      (same arguments as census.py; the packet is this directory)
"""
import argparse, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census  # noqa: E402

census.HERE = HERE
_check = census.operand_check


def str_operands(t, fn, start):
    out = []
    rr, ro = t.sec['.data.rel.ro'], t.sec['.rodata']
    for o, k, _, _ in fn[2]:
        if k not in census.PC:
            continue
        dest = start + o + 4 + struct.unpack('<i', t.read(start + o, 4))[0]
        if not rr[0] <= dest < rr[0] + rr[2]:
            continue
        ptr, n = t.rel.get(dest), struct.unpack('<Q', t.read(dest + 8, 8))[0]
        if ptr is not None and ro[0] <= ptr < ro[0] + ro[2] and 1 <= n <= 128:
            out.append(t.read(ptr, n))
    return out


def operand_check(t, obj, fn, start):
    counts, bad, text = _check(t, obj, fn, start)
    return counts, bad, text + str_operands(t, fn, start)


census.operand_check = operand_check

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
