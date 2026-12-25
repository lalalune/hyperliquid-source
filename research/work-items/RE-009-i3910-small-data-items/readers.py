#!/usr/bin/env python3
"""Who names the nine items in node #115, and which registered windows cover them. Prints; nothing depends on it.

A code reference is a four-byte field in .text that holds the distance to the item. Such a field can also be a chance
value inside other instructions, so a hit is not proof of a reader.
"""
import bisect
from collections import Counter
import json
import struct

import numpy as np

from verify import HERE, ROOT, byte_progress, data

image = data.Image()
target, records = image.target, json.loads((HERE / 'records.json').read_text())
code = byte_progress.load_registry(ROOT)
windows = sorted((w['start'], w['end'], w['component'], w.get('dependency', '')) for w in code['windows']
                 if w['target'] == 'node115')
covered = sorted((w['address'], w['address'] + w['size'], w['id'], w['section']) for w in
                 code.get('data_windows', []) + byte_progress.load_registry(ROOT, 'research/data-windows.json')['data_windows']
                 if w['id'] not in {f"node115-storage-small-{r['address']:x}" for r in records['strings']})


def inside(rows, at):
    i = bisect.bisect_right(rows, (at, float('inf'))) - 1
    return rows[i] if i >= 0 and at < rows[i][1] else None


text = target.secs['.text']
raw = target.data[text['offset']:text['offset'] + text['size']]
hits = {r['address']: [] for r in records['strings'] + records['tables']}
for shift in range(4):
    n = (len(raw) - shift) // 4
    to = np.frombuffer(raw, '<i4', n, shift).astype(np.int64) + text['address'] + shift + 4 + 4 * np.arange(n)
    for at in hits:
        hits[at] += [text['address'] + shift + 4 * int(j) for j in np.nonzero(to == at)[0]]
rela = target.secs['.rela.dyn']
rows = struct.iter_unpack('<QQq', target.data[rela['offset']:rela['offset'] + rela['size']])
place = {row[0]: rela['address'] + 24 * i for i, row in enumerate(rows)}

for row in records['strings'] + records['tables']:
    at = row['address']
    owners = Counter('/'.join(filter(None, w[2:])) if (w := inside(windows, h)) else 'no window' for h in hits[at])
    pointers = [hex(a) for a, to in image.pointer.items() if to == at]
    overlap = [w[2] for w in covered if w[0] < at + row['size'] and at < w[1]]
    print(f"{at:#x}+{row['size']}: {len(hits[at])} code fields {dict(owners.most_common())}; pointers at {pointers}; "
          f'data windows now {overlap or None}')
for row in records['tables']:
    slots = [row['address'] + r['offset'] for r in row['relocations']]
    entries = sum(1 for s in slots if inside(covered, place[s]))
    goals = Counter(w[2] if (w := inside(covered, r['addend'])) and r['addend'] + len(t) // 2 <= w[1] else None
                    for r, t in zip(row['relocations'], row['pointees']))
    print(f"{row['address']:#x}: {entries} of {len(slots)} .rela.dyn entries in a data window; pointees in {dict(goals)}")
