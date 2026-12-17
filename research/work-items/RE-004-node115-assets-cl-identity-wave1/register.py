#!/usr/bin/env python3
"""Idempotently register this packet's windows in the byte registry of the current checkout.

Run from the repository root: python3 research/work-items/<packet>/register.py
Refuses overlaps with windows of other packets; re-running replaces this packet's own entries.
"""
import hashlib
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = Path.cwd().resolve()
REL = PACKET.relative_to(ROOT).as_posix()
REGISTRY = ROOT / 'research' / 'byte-windows.json'
PROGRESS = ROOT / 'research' / 'progress.json'


def main():
    doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
    prefix = doc['window_prefix']
    registry = json.loads(REGISTRY.read_text(encoding='utf-8'))
    had = {w['id'] for w in registry['windows'] if w['id'].startswith(prefix)}
    others = [w for w in registry['windows'] if not w['id'].startswith(prefix)]
    new = []
    for w, rec in zip(doc['windows'], doc['records']):
        for item in others:
            if item.get('target') == 'node115' and item['start'] < w['end'] and w['start'] < item['end']:
                raise SystemExit(f"{w['id']} overlaps registered window {item['id']}")
        new.append((w, rec))
    registry['windows'] = others + [w for w, _ in new]
    for name in ('windows.json', 'README.md', 'bodies.bin'):
        registry['evidence_sha256'][f'{REL}/{name}'] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    REGISTRY.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False) + '\n', encoding='utf-8')
    fresh = [(w, rec) for w, rec in new if w['id'] not in had]
    raw = sum(1 for w, rec in fresh if rec['raw_equal_bytes'] == rec['bytes'])
    norm = len(fresh) - raw
    if fresh:
        text = PROGRESS.read_text(encoding='utf-8')
        progress = json.loads(text)
        component = {w['component'] for w, _ in fresh}
        if len(component) != 1:
            raise SystemExit('packet must register exactly one component')
        row = progress['components'][component.pop()]
        row['raw_equal_bodies'] += raw
        row['normalized_only_bodies'] += norm
        indent = 2 if text.startswith('{\n  "') else (1 if text.startswith('{\n "') else None)
        if indent is None:
            PROGRESS.write_text(json.dumps(progress, separators=(',', ':'), ensure_ascii=False) + '\n', encoding='utf-8')
        else:
            PROGRESS.write_text(json.dumps(progress, indent=indent, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'registered {len(fresh)} new windows ({raw} raw-equal, {norm} relocation-qualified); '
          f'{len(new)} total for {prefix}')


if __name__ == '__main__':
    main()
