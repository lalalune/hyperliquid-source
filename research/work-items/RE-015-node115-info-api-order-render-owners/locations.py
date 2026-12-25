#!/usr/bin/env python3
"""Panic Location census of the order-row renderers, the twin 0x58ec4f0 and the info-api collectors.

Reuses the Location scanner of ../RE-015-node115-info-api-core-owners/owners.py (same ELF reading, same
crate grouping) with this packet's target list. Static reading only. Output: locations.json on stdout.
"""
from pathlib import Path
HERE = Path(__file__).resolve().parent
OWNERS = HERE.parent / 'RE-015-node115-info-api-core-owners' / 'owners.py'
TARGETS = '[0x23db9b0, 0x23dbe90, 0x23de9f0, 0x23de360, 0x23ddd90, 0x234e5f0, 0x236a2e0, 0x2427800, 0x2427470, 0x58ec4f0, 0x2367170, 0x2362850, 0x23d3510, 0x23d3800, 0x514d080, 0x2c7fd80]'
lines = OWNERS.read_text().splitlines()
for i, l in enumerate(lines):
    if l.startswith('TARGETS = '):
        lines[i] = 'TARGETS = ' + TARGETS
    elif l.startswith('CONTEXT = '):
        lines[i] = 'CONTEXT = []'
code = chr(10).join(lines) + chr(10)
exec(compile(code, str(OWNERS), 'exec'), dict(__name__='__main__', __file__=str(OWNERS)))
