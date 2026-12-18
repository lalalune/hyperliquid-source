#!/usr/bin/env python3
"""Offline check of the committed results against node #115. No build is needed.

1. Repeat the reference scan and the target-only partition; compare every kind's
   object count and bytes with results.json, and every object with objects.tsv.xz.
2. Recompute the normal form of each equal range from the target. results.json
   holds the SHA-256 that report.py made from the compiled side only.
3. Every pointer inside an equal range must lead to an FDE start, an equal range,
   writable storage or a named symbol.
"""
import argparse
import bisect
import hashlib
import json
import lzma
from pathlib import Path
import struct

import partition
import scan

HERE = Path(__file__).resolve().parent


def equal_ranges():
    for line in lzma.decompress((HERE / 'equal-ranges.tsv.xz').read_bytes()).decode().splitlines():
        va, size, source, base = line.split('\t')
        yield int(va, 16), int(size), int(source), int(base, 16)


def digest(node, rel, slots, rows):
    """SHA-256 over the normal form: pointers zero, cells relative to the function section."""
    total = hashlib.sha256()
    for va, size, _, base in rows:
        body = bytearray(node.read(va, size))
        for slot in slots[bisect.bisect_left(slots, va):bisect.bisect_left(slots, va + size)]:
            body[slot - va:slot - va + 8] = bytes(8)
        if base:
            for at in range(0, size, 4):
                cell = struct.unpack_from('<i', body, at)[0]
                struct.pack_into('<I', body, at, va + at + cell - base & 0xffffffff)
        total.update(struct.pack('<QQ', va, size) + hashlib.sha256(body).digest())
    return total.hexdigest()


def stray_pointers(node, rel, slots, rows):
    starts = {s for s, _ in node.functions()}
    lows = [(va, va + size) for va, size, _, _ in rows]
    firsts = [a for a, _ in lows]
    stray = 0
    for va, size, _, _ in rows:
        for slot in slots[bisect.bisect_left(slots, va):bisect.bisect_left(slots, va + size)]:
            _, name, value = rel[slot]
            if name or value in starts or node.section(value) in ('.bss', '.data', '.tbss', '.plt'):
                continue
            i = bisect.bisect_right(firsts, value) - 1
            # ranges may nest, so look back over a few candidates
            stray += not any(a <= value <= b for a, b in lows[max(0, i - 8):i + 1])
    return stray


def main(scan_again=True):
    results = json.loads((HERE / 'results.json').read_text())
    node = scan.Node()
    rel = node.relocations()
    slots = sorted(rel)
    rows = list(equal_ranges())
    assert len(rows) == results['equal_ranges']
    assert digest(node, rel, slots, rows) == results['equal_ranges_sha256'], 'a compared object differs from the node'
    stray = stray_pointers(node, rel, slots, rows)
    assert stray == 0, stray
    print(f'{len(rows)} compiled objects equal the node; every pointer in them is accounted for')
    if scan_again:
        scan.scan()
        part = partition.Partition(node, scan.load()).run()
        for section, kinds in part.summary().items():
            expected = results['sections'][section]
            assert expected['no_rule_bytes'] == kinds.pop('(no rule)')[1]
            assert {k: (v['objects'], v['bytes']) for k, v in expected['kinds'].items()} == {k: tuple(v) for k, v in kinds.items()}
        listed = [line.split('\t')[:3] for line in
                  lzma.decompress((HERE / 'objects.tsv.xz').read_bytes()).decode().splitlines()]
        assert listed == [[f'{a:x}', str(b - a), k] for a, b, k in part.objects]
        print(f'{len(listed)} objects partition .rodata, .data.rel.ro and .data as recorded')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--quick', action='store_true', help='skip the disassembly')
    main(not ap.parse_args().quick)
