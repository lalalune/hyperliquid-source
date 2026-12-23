#!/usr/bin/env python3
"""Run ../RE-002-node115-data-objects/compare.py on one build and keep the compiled bytes it found equal.

    capture.py TAG DEPS...

A drop-in for compare.py (same arguments, same comparison pickle). It also writes
work/RE-002-node115-data-object-windows/<TAG>.pickle: for every whole, non-merge data input section that
compare.py placed in node .data.rel.ro or .data with verdict `equal`, the compiled section bytes, its relocation
rows with their resolved targets, the object and section names, and the node addresses of the compiled
functions through which the comparison reached it. compare.py itself is not changed.
"""
import pickle
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
import compare  # noqa: E402
import objects  # noqa: E402
import scan  # noqa: E402

SECTIONS = ('.data.rel.ro', '.data')
OUT = scan.CACHE.parent / 'RE-002-node115-data-object-windows'
seen, consumer, comparers = {}, [None], []
symbol, data, run = compare.Comparer.symbol, compare.Comparer.data, compare.Comparer.run


def target(comparer, obj, sym, add):
    """Name of a relocation target: the symbol, or the section and the string at symbol + addend."""
    home, s = comparer.resolve(obj, sym)
    if home is None:
        return ('undefined', s[0], None)
    name, _, flags = home.secs[s[3]][:3]
    if flags & objects.EXEC:
        return ('function', s[0], None)
    text = None
    if flags & objects.STRINGS:
        body = home.body(s[3])
        at = s[4] + add
        if 0 <= at < len(body):
            text = body[at:body.index(b'\0', at)] if b'\0' in body[at:] else body[at:]
    return ('data', s[0] or name, text)


def traced_symbol(self, obj, sym, addend, node_base, ctx):
    outer = consumer[0] is None
    if outer:
        consumer[0] = ctx[2] if ctx else -1
    try:
        return symbol(self, obj, sym, addend, node_base, ctx)
    finally:
        if outer:
            consumer[0] = None


def traced_data(self, obj, sec, offset, va, ctx):
    verdict = data(self, obj, sec, offset, va, ctx)
    name, typ, flags, _, size, _, _ = obj.secs[sec]
    base = va - offset
    if verdict == compare.EQUAL and typ != 8 and size and not flags & objects.MERGE \
            and self.t.node.section(base) in SECTIONS:
        row = seen.get((base, size))
        if row is None:
            body = obj.body(sec)
            row = seen[(base, size)] = {
                'object': obj.name, 'section': name, 'body': bytes(body[:size]), 'consumers': set(),
                'relocations': [(off, kind, add, *target(self, obj, sym, add)) for off, kind, sym, add in obj.rela(sec)]}
        if consumer[0] is not None and consumer[0] >= 0:
            row['consumers'].add(consumer[0])
    return verdict


def traced_run(self, *args, **kwargs):
    comparers.append(self)
    return run(self, *args, **kwargs)


def main():
    compare.Comparer.symbol, compare.Comparer.data, compare.Comparer.run = traced_symbol, traced_data, traced_run
    compare.main()
    ranges = comparers[0].ranges
    # a provisional `equal` inside a cycle that was later settled otherwise is dropped here
    kept = {key: row for key, row in seen.items() if ranges.get(key, ('',))[0] == compare.EQUAL}
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / f'{sys.argv[1]}.pickle').open('wb') as handle:
        pickle.dump({'tag': sys.argv[1], 'sections': kept}, handle)
    print('captured', len(kept), 'sections', sum(k[1] for k in kept), 'bytes', flush=True)


if __name__ == '__main__':
    main()
