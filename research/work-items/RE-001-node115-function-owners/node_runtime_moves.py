"""node-runtime-lead owner moves (issue 3927): Location and caller evidence for each node-runtime row of moved-windows.tsv this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/node_runtime_moves.py

The two gossip_rpc_request polls of RE-012-i3911-gossip-request-polls were registered under transport. Their own first-party
Locations are node/src/gossip_rpc_client.rs:73 (research/components.json: node-runtime) and the inlined base/src/lu.rs wrappers
(foundation, below node). net_utils (transport) is below node and holds none of their Locations; the transport-lead moves of
2026-12-18 moved node-crate gossip code to node-runtime on the same ground. Every direct caller holds node-runtime Locations.
The exchange poll they call (0x2b69d20, net_utils Locations) stays under transport.
"""
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import decode  # noqa: E402
from features import Features  # noqa: E402

MOVES = [0x2ae0100, 0x2cb1eb0]
LOWER = {'foundation'}


def main():
    F = Features(decode.Image(), decode.load())
    windows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
    for start in MOVES:
        row, w = moved[start], windows[start]
        if not (w['id'] == row['window_id'] and w['end'] - w['start'] == F.size[start]):
            raise AssertionError(hex(start))
        locs = sorted(F.locations[start])
        comps = {F.component.get(p) for p, _, _ in locs}
        print(f'{start:#x} {row["window_id"]} {row["old_component"]}->{row["new_component"]}')
        for p, line, col in locs:
            print(f'    location {p}:{line}:{col} [{F.component.get(p)}]')
        if not (comps - LOWER == {row['new_component']}):
            raise AssertionError(comps)
        callers = sorted(F.callers[start])
        if not (callers):
            raise AssertionError(hex(start))
        for c in callers:
            cc = sorted({str(F.component.get(p)) for p, _, _ in F.locations.get(c, ())})
            print(f'    caller {c:#x} location components {cc}')
            if not (row['new_component'] in cc):
                raise AssertionError(hex(c))
        if not (w['component'] == row['new_component'] and w.get('dependency', '') == row['new_dependency']):
            raise AssertionError()
    print('OK', len(MOVES), 'moves')


if __name__ == '__main__':
    main()
