#!/usr/bin/env python3
"""Census of the derived harnesses. The comparison is the one of RE-002-node115-serde-family-b.

census.py --discover OBJDIR[,...]   list uncovered FDEs that the objects reproduce in functions.tsv
census.py --control OBJDIR[,...]    count the rows of functions.tsv that other objects reproduce (nothing is written)
census.py --write|--register|--verify   as in that packet's census.py, on this packet's files
"""
import gzip
import importlib.util
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('family_census', HERE.parent / 'RE-002-node115-serde-family-b/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE, census.CRATE = HERE, '*'                    # objects of either harness
census.PREFIX, census.SHARD = 'node115-owned-tree-', 'research/byte-windows/owned-tree-map-readers.json'
census.SOURCE_KIND = 'first-party clean-room rebuild'
DEPENDENCY = {'crate': 'vendored-crates', 'sysroot:core': 'rust-core', 'sysroot:alloc': 'rust-alloc', 'sysroot:std': 'rust-std'}
OWNERS = census.ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
# The owner table has no owner for these; the type of the only matching body and its callers give one.
OWN = {'drop_in_place::<family_b::misc::ExchangeMisc>': 'component:exchange'}


def functions():
    rows = [x.split('\t') for x in (HERE / 'functions.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    return {int(a, 16): (t, c, d) for a, t, c, d in rows}


census.functions = functions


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
    kind, _, name = owner.partition(':')
    if kind == 'component':
        return name, ''
    if kind == 'crate':
        return 'foundation', DEPENDENCY['crate']
    return ('foundation', DEPENDENCY[owner]) if owner in DEPENDENCY else None


def type_of(symbol):
    names = re.findall(r'(?:family_b|fam_a_decode)::(?:\w+::)*?([A-Z]\w*)', symbol)
    names = [n for n in names if n != 'L1Map'] or names
    m = re.search(r'\b(serde_json|serde_core|serde|rmp_serde|rmp|alloc|core|std|indexmap|hashbrown)::', symbol)
    return names[0] if names else m[1] if m else None


def discover(objdirs):
    t, own = census.base.Target(), owners()
    old = {}
    if (HERE / 'functions.tsv').exists():
        old = {int(x.split('\t')[0], 16): x for x in (HERE / 'functions.tsv').read_text(encoding="utf-8").splitlines()[1:]}
    hit = census.occupied()
    wanted = [a for a in t.fde if a not in old and t.fde[a] - a >= 60 and not hit(a, t.fde[a])]
    for a, found in census.candidates(t, objdirs, wanted).items():
        for obj, fn, _ in found:
            name = census.demangle(fn[0])
            where = allocation(own.get(a) or next((v for k, v in OWN.items() if k in name), ''))
            if where and type_of(name) and not census.operands(t, obj, fn, a)[1]:
                old[a] = f'{a:#x}\t{type_of(name)}\t{where[0]}\t{where[1]}'
                break
    (HERE / 'functions.tsv').write_text('\n'.join(['start\ttype\tcomponent\tdependency'] + [old[a] for a in sorted(old)]) + '\n', encoding="utf-8")
    print(len(old), 'functions', sum(t.fde[a] - a for a in old), 'bytes')


def control(objdirs):
    t, rows = census.base.Target(), functions()
    good = {a for a, found in census.candidates(t, objdirs, list(rows)).items() for obj, fn, _ in found if not census.operands(t, obj, fn, a)[1]}
    print(f'control {len(good)} of {len(rows)} functions, {sum(t.fde[a] - a for a in good)} of {sum(t.fde[a] - a for a in rows)} bytes')


if __name__ == '__main__':
    mode, *rest = sys.argv[1:]
    dict(discover=discover, control=control, write=census.write, register=census.register, verify=census.verify)[mode.strip('-')](
        *rest or ([''] if mode == '--verify' else []))
