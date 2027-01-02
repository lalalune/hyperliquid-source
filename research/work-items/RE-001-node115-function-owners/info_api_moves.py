"""info-api-lead owner moves (issue 3921): direct-caller evidence for each info-api row of moved-windows.tsv this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/info_api_moves.py

Each move below names a window registered under info-api whose every direct call/jmp site in #115 .text lies in a
window registered under the new component. 0x2a38440 reads the eth_usingBigBlocks flag; its caller 0x2a24be0 is
evm-rpc, and that function is called only from evm-rpc 0x2cff780. 0x3dd4ec0 is a differing-callee copy of the info
builder-keys body; its one caller is the l1-shared vote helper 0x451db50 (BTreeSet<Address> from_iter), which is
called only from l1-shared 0x36874e0. The hourly copy registration (RE-001-node115-exact-copy-registration owners.py)
places 0x3dd4ec0 again by inheritance, because its only caller is in a SHARED component, so it is info-api on main
again and is no longer checked here; its owner stays an open doubt.

HOP_MOVES are profiled-lock closures (RE-012-node115-profiled-reads-01 / -locks-02) first registered under info-api
because an older info-api inventory listed them. Each one is called only from a generic foundation profiled-lock
wrapper, and every caller of that wrapper is an unregistered function whose owners.tsv row is proved by its own
Location: 0x2a5ac50 <- 0x29be600 <- 0x2af7150 and 0x4fc7980 <- 0x4f1a940 <- 0x4dfe6d0 (both
node/src/consensus/execution_state.rs:128, consensus); 0x4fc1160 <- 0x4f2baf0 <- 0x4ec71b0 (node/src/artifact.rs:26,
node-runtime).
"""
import csv
import gzip
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402

MOVES = [0x2a38440]
HOP_MOVES = [0x2a5ac50, 0x4fc7980, 0x4fc1160]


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
    with gzip.open(HERE / 'owners.tsv.gz', 'rt') as fh:
        owners = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
    for start in HOP_MOVES:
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
            if not (w and w['component'] == 'foundation'):
                raise AssertionError(hex(s))
            up = sorted(int(base + o) for o in op[dest == w['start']])
            print(f'    site {s:#x} in {w["id"]} [foundation] called from {len(up)} site(s)')
            if not (up):
                raise AssertionError(hex(s))
            for u in up:
                if not (owner(u) is None):
                    raise AssertionError(hex(u))
                fn = max(k for k in owners if k <= u)
                o = owners[fn]
                if not (int(o['end_va'], 16) > u):
                    raise AssertionError(hex(u))
                print(f'        site {u:#x} in unregistered {fn:#x}: {o["class"]} {o["owner"]} {o["rule"]} {o["evidence"]}')
                if not (o['class'] == 'proved' and o['rule'] == 'own-location'):
                    raise AssertionError(hex(u))
                if not (o['owner'] == 'component:' + row['new_component']):
                    raise AssertionError(hex(u))
        if not (me['component'] == row['new_component'] and me.get('dependency', '') == row['new_dependency']):
            raise AssertionError()
    print('OK', len(MOVES) + len(HOP_MOVES), 'moves')


if __name__ == '__main__':
    main()
