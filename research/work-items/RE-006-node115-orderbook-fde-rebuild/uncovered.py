#!/usr/bin/env python3
"""List orderbook candidate FDEs (candidates.json) that no registered node115 window covers.

Coverage = census.occupied_intervals() (other packets' windows) plus this packet's own
windows.json. Run from the repository root. Prints the count and the uncovered extents by size.
"""
import bisect
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census  # noqa: E402

cand = census.candidates()
own = [(w['start'], w['end']) for w in json.loads((HERE / 'windows.json').read_text())['windows']]
occ = sorted(census.occupied_intervals() + own)
starts = [a for a, _ in occ]


def covered(a):
    i = bisect.bisect_right(starts, a) - 1
    return i >= 0 and occ[i][1] > a


free = sorted((e - a, a, at) for a, (e, at) in cand.items() if not covered(a))
print(f'candidates {len(cand)} uncovered {len(free)} ({sum(n for n, _, _ in free)} B)')
for n, a, at in free[: int(sys.argv[1]) if len(sys.argv) > 1 else 10]:
    print(hex(a), n, at)
