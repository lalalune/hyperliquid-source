#!/usr/bin/env python3
"""Compare the selected functions of the builds in builds.tsv with node #115.

Selection, controls and registration are those of RE-005-node115-serialization-unit-partitions/census.py. This file adds
the one relocation kind that packet leaves out: R_X86_64_GOTTPOFF, which the target's linker relaxed to a constant offset
from the thread pointer.

census.py --write OUT      select the rows of windows.tsv from fresh objects, write bodies.bin and census.json
census.py --verify [OUT]   recheck the saved bodies (and, with OUT, that fresh objects still give them)
census.py --register       write this packet's registry shard
"""
import importlib.util, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('units_census', HERE.parent / 'RE-005-node115-serialization-unit-partitions/census.py')
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
base = u.base
u.HERE, u.SHARD, u.PREFIX = HERE, 'research/byte-windows/serialization-keyed-map-visitors.json', 'node115-serialization-keyed-'
GOTTPOFF = 22
KEYS = -0x450            # thread-pointer offset of std's RandomState key pair, the only thread-local these functions use
rows_for, operand_check, destination, fits = base.rows_for, base.operand_check, u.destination, u.fits


def rows(fn):
    return [dict(r, relaxation='gottpoff-ie-le') if r['type'] == GOTTPOFF else r for r in rows_for(fn)]


def operands(t, obj, fn, start):
    tls = [r for r in fn[2] if r[1] == GOTTPOFF]
    counts, bad, text = operand_check(t, obj, (*fn[:2], [r for r in fn[2] if r[1] != GOTTPOFF], *fn[3:]), start)
    for off, _, sym, add in tls:
        counts['thread-local'] += 1
        if 'RandomState' not in sym.name or add != -4 or struct.unpack('<i', t.read(start + off, 4))[0] != KEYS:
            bad.append((off, 'thread-local'))
    return counts, bad, text


def reaches(t, start, r):
    if r['type'] == GOTTPOFF:
        return struct.unpack('<i', t.read(start + r['offset'], 4))[0], None
    return destination(t, start, r)


def equal(*args):
    try:
        return fits(*args)
    except ValueError:   # the bytes around a thread-local field are not the named instruction rewrite
        return False


base.PC += (GOTTPOFF,)
base.rows_for, base.operand_check, u.destination, u.fits = rows, operands, reaches, equal

if __name__ == '__main__':
    {'--write': u.write, '--verify': u.verify, '--register': u.register}[sys.argv[1]](*sys.argv[2:])
