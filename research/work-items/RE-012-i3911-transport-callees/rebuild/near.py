#!/usr/bin/env python3
"""Names for four report writers whose harness no longer gives their exact code.

  near.py WORK    reads WORK/objs/line-total.pkl.xz and line-rows.pkl.xz, writes near.tsv

With today's src/ the harness gives the writers with 518 and 615 bytes; #115 has 521 and 621. Their operands are paired in order. That is
accepted only if both have the same number and every import and allocator entry stands at the same place with the same name.
0x2d4e520 is registered with the body of 0x476f710, so it is paired with the same compiled function.
"""
import lzma
from pathlib import Path
import pickle
import re
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import callees  # noqa: E402
import compare  # noqa: E402

NEAR = {0x476f710: ('line-total', 518), 0x2d4e520: ('line-total', 518), 0x476f4a0: ('line-rows', 615), 0x476f920: ('line-rows', 615)}


def operands(image, start):
    """(offset, destination) of every operand of #115 that leaves the function, in order."""
    size = image.starts[start]
    code = image.read(start, size)
    for off, (form, end, _) in sorted(callees.engine.decode(code, start)[0].items()):
        if form in ('rip', 'branch'):
            to = start + end + struct.unpack_from('<i', code, off)[0]
            if not start <= to < start + size:
                yield off, to


def allocator_ok(name, to):
    """An allocator entry stands at the same place with the same name: a _rjem_ name must
    name the registered entry at the destination, and a registered entry must not be
    paired with another compiled name."""
    if not to.startswith('0x'):
        return not name.startswith('_rjem_')
    if name.startswith('_rjem_'):
        return compare.placer.JEMALLOC.get(re.sub(r'^_rjem_(je_)?', '', name)) == int(to, 16)
    return int(to, 16) not in compare.placer.JEMALLOC.values()


def names(work, build, size):
    """The names behind the relocation fields of line::logs::write with that size; the instances must agree."""
    found = {}
    for file, data in pickle.loads(lzma.decompress((work / 'objs' / f'{build}.pkl.xz').read_bytes())):
        obj = compare.uc.Object(data)
        for symbols, sec, value, length in obj.functions():
            if length == size and any(callees.plain(s) == 'line::logs::write' for s in symbols):
                row = []
                for at, (_, i, _) in sorted(obj.relocations(sec).items()):
                    if value <= at < value + length:
                        name, section = obj.syms[i][0], obj.syms[i][2]
                        row.append(obj.text(name) if name else re.sub(r'^\.text\.', '', obj.section_name(section)))
                found.setdefault(tuple(map(callees.plain, row)), row)
    callees.require(len(found) == 1, f'{build}: {len(found)} different writers of {size} bytes')
    return next(iter(found.values()))


def main(work):
    target, rows = callees.Target(), []
    for start, (build, size) in sorted(NEAR.items()):
        there, here = list(operands(target.image, start)), names(work, build, size)
        callees.require(len(there) == len(here), f'{start:#x}: {len(there)} operands, {len(here)} compiled')
        code = target.operands(start)
        for (off, _), name in zip(there, here):
            to = target.final(code[off]) if off in code else None
            if to:
                callees.require(to.startswith('0x') or to == name, f'{start:#x}+{off}: {name}, #115 has {to}')
                callees.require(allocator_ok(name, to), f'{start:#x}+{off}: allocator {name}, #115 has {to}')
                rows.append((hex(start), off, to, build, name))
    (HERE.parent / 'near.tsv').write_text('\n'.join('\t'.join(map(str, r)) for r in [('function', 'field', 'destination', 'build', 'compiled'), *rows]) + '\n')
    print('near', len(rows), 'rows')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]).resolve())
