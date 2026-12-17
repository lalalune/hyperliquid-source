#!/usr/bin/env python3
"""Idempotently register this packet's windows in research/byte-windows.json.

Run from a repository root (the publisher runs it inside a clean checkout of
main before `make catalogue`). Removes every window carrying this packet's id
prefix, appends the current windows.json entries and re-pins the packet
evidence digests. Refuses to rewrite the registry if a serialization
round-trip would change unrelated bytes.
"""
import hashlib
import json
import sys
from pathlib import Path

PACKET = 'research/work-items/RE-006-node115-orderbook-fde-rebuild'
PREFIX = 'node115-re006-obfde-'
PINNED = ('README.md', 'windows.json', 'bodies.bin')


def dump(doc, newline, ascii_only=False):
    return json.dumps(doc, separators=(',', ':'), ensure_ascii=ascii_only) + ('\n' if newline else '')


def main():
    root = Path.cwd()
    reg_path = root / 'research/byte-windows.json'
    text = reg_path.read_text(encoding='utf-8')
    reg = json.loads(text)
    newline = text.endswith('\n')
    ascii_only = next((a for a in (False, True) if dump(reg, newline, a) == text), None)
    if ascii_only is None:
        sys.exit('register: registry serialization round-trip differs; refusing to rewrite')
    doc = json.loads((root / PACKET / 'windows.json').read_text())
    if doc['target']['sha256'] != reg['targets']['node115']['sha256']:
        sys.exit('register: target digest mismatch')
    new = doc['windows']
    if any(not w['id'].startswith(PREFIX) for w in new):
        sys.exit('register: foreign window id')
    kept = [w for w in reg['windows'] if not w['id'].startswith(PREFIX)]
    occupied = sorted((w['start'], w['end']) for w in kept if w['target'] == 'node115')
    import bisect
    for w in new:
        i = bisect.bisect_right(occupied, (w['start'], float('inf')))
        if (i > 0 and occupied[i - 1][1] > w['start']) or (i < len(occupied) and occupied[i][0] < w['end']):
            sys.exit(f'register: {w["id"]} overlaps an existing window')
    reg['windows'] = kept + new
    for name in PINNED:
        rel = f'{PACKET}/{name}'
        reg['evidence_sha256'][rel] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    out = dump(reg, newline, ascii_only)
    if out != text:
        reg_path.write_text(out, encoding='utf-8')
    print(f'register: {len(new)} windows / {sum(w["end"] - w["start"] for w in new)} B under {PREFIX}*')


if __name__ == '__main__':
    main()
