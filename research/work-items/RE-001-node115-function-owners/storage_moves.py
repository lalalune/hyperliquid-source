"""storage-lead owner moves (issue 3910): direct-caller evidence for each storage row of moved-windows.tsv this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/storage_moves.py

A savep<T> body is a generic instance (templates 'savep ' at 0x44e417). Repository practice registers each instance
under the component of the code that instantiates it (abci write_value<T> 0x422ed40, transport alert savep 0x4773b90).
Each move below names an instance whose every direct caller in #115 .text is registered under the new component.
"""
import csv
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402

MOVES = [0x422f030, 0x26a4e10, 0x50dd6e0, 0x50df110]


def main():
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text, = [s for s in elf_index.sections(node) if s['name'] == '.text']
    base, off, size = text['address'], text['offset'], text['size']
    buf = np.frombuffer(node, dtype=np.uint8, count=size, offset=off)
    op = np.flatnonzero((buf[:-4] == 0xE8) | (buf[:-4] == 0xE9))
    rel = buf[op[:, None] + np.arange(1, 5)].astype(np.uint32)
    disp = (rel[:, 0] | rel[:, 1] << 8 | rel[:, 2] << 16 | rel[:, 3] << 24).view(np.int32).astype(np.int64)
    dest = base + op + 5 + disp
    windows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115']
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}

    def owner(va):
        hit = [w for w in windows if w['start'] <= va < w['end']]
        return hit[0] if hit else None

    for start in MOVES:
        row = moved[start]
        me = owner(start)
        if not (me and me['start'] == start and me['id'] == row['window_id']):
            raise AssertionError(hex(start))
        sites = sorted(int(base + o) for o in op[dest == start])
        print(f'{start:#x} {row["window_id"]} {row["old_component"]}->{row["new_component"]}: {len(sites)} direct call/jmp site(s)')
        if not (sites):
            raise AssertionError(hex(start))
        for s in sites:
            w = owner(s)
            print(f'    site {s:#x} in {w["id"] if w else None} [{w["component"] if w else None}] {w["label"][:70] if w else ""}')
            if not (w and w['component'] == row['new_component']):
                raise AssertionError(hex(s))
        if not (me['component'] == row['new_component'] and me.get('dependency', '') == row['new_dependency']):
            raise AssertionError()
    print('OK', len(MOVES), 'moves')


if __name__ == '__main__':
    main()
