#!/usr/bin/env python3
"""List every #115 .eh_frame FDE of the same length whose bytes equal bodies.bin outside the recorded relocation
fields (twin check for 0x4e05c10). Parsed, never executed. Standard library only. MIT."""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def main():
    d = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    rec = json.loads((HERE / 'records.json').read_text())['records'][0]
    body = (HERE / 'bodies.bin').read_bytes()
    mask = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + 4)}
    text = next(s for s in sections(d) if s['name'] == '.text')
    _, rows, _ = fde_extents(d)
    hits = []
    for r in rows:
        if r['end'] - r['start'] != len(body):
            continue
        o = text['offset'] + r['start'] - text['address']
        t = d[o:o + len(body)]
        if all(t[i] == body[i] for i in range(len(body)) if i not in mask):
            hits.append(hex(r['start']))
    print(f'{len(rows)} FDEs scanned; {len(body)}-byte FDEs equal outside relocations: {hits}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
