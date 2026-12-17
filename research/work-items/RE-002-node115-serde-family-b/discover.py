#!/usr/bin/env python3
"""List node #115 functions outside functions.tsv that the harness objects reproduce: extra.tsv.

discover.py OBJDIR[,OBJDIR...]

A candidate is a complete FDE that no registered window covers, at least 60 bytes long, with an
object function of the same length that census.py accepts (bytes equal outside relocation fields,
operands of the same kind). Its owner comes from RE-001-node115-function-owners/owners.tsv.gz
(classes "proved" and "lead"); functions of unknown or native owners are left out. A component
owner keeps its component; crates and the Rust sysroot are tagged as dependencies of foundation.
The type column is the first harness type named by the symbol, or the crate, so that census.py
can check that the symbol names it.
"""
import gzip
import re
import sys

import census

MIN_BYTES = 60
DEPENDENCY = {'crate': 'vendored-crates', 'sysroot:core': 'rust-core', 'sysroot:alloc': 'rust-alloc', 'sysroot:std': 'rust-std'}
OWNERS = census.ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'


def owners():
    out = {}
    with gzip.open(OWNERS, 'rt') as f:
        next(f)
        for line in f:
            row = line.rstrip('\n').split('\t')
            if row[4] in ('proved', 'lead') and row[5]:
                out[int(row[0], 16)] = row[5]
    return out


def allocation(owner):
    """(component, dependency or '') of an owner, or None when it is not attributable here."""
    kind, _, name = owner.partition(':')
    if kind == 'component':
        return name, ''
    if kind == 'crate':
        return 'foundation', DEPENDENCY['crate']
    return ('foundation', DEPENDENCY[owner]) if owner in DEPENDENCY else None


def type_of(symbol):
    m = re.search(r'family_b::(?:\w+::)*?([A-Z]\w*)', symbol)
    if m:
        return m[1]
    m = re.search(r'\b(serde_json|serde_core|serde|rmp_serde|rmp|alloc|core|std|indexmap|hashbrown)::', symbol)
    return m[1] if m else None


def main(objdirs):
    t, fam, own = census.base.Target(), census.functions(), owners()
    hit = census.occupied(all_windows=True)
    wanted = [a for a in t.fde if a not in fam and t.fde[a] - a >= MIN_BYTES and not hit(a, t.fde[a])]
    rows = []
    for a, found in sorted(census.candidates(t, objdirs, wanted).items()):
        where = allocation(own.get(a, ''))
        if where is None:
            continue
        for obj, fn, _ in found:
            name = census.demangle(fn[0])
            typ = type_of(name)
            if typ and not census.operands(t, obj, fn, a)[1]:
                rows.append((a, typ, *where))
                break
    with open(census.HERE / 'extra.tsv', 'w') as f:
        f.write('start\ttype\tcomponent\tdependency\n')
        for a, typ, comp, dep in rows:
            f.write(f'{a:x}\t{typ}\t{comp}\t{dep}\n')
    print(len(rows), 'functions', sum(t.fde[a] - a for a, *_ in rows), 'bytes')


if __name__ == '__main__':
    main(sys.argv[1])
