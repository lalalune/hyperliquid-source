"""Full membership leaf under no parent or a non-full parent."""
import runpy
from pathlib import Path

leaf = Path(__file__).resolve().parents[1] / 'leaf-write/replay.py'
check = runpy.run_path(str(leaf))['check']
cases = []
for credit in (0, 1):
    for slot in range(12):
        cases.append((credit, 2*slot, [(range(1, 22, 2), 0, 0, [])], [232, 328]))
        for count in (1, 3, 9):
            for branch in range(count+1):
                tree = [(range(23, 24*count, 24), 0, 0, range(1, count+2))]
                for i in range(count+1):
                    tree.append((range(24*i+1, 24*i+22, 2), 0, i, []))
                cases.append((credit, 24*branch+2*slot, tree, [232]))
        # Ten separators, five keys in every leaf except the one splitting.
        for branch in range(11):
            separators = []
            tree = [(separators, 0, 0, range(1, 12))]
            start = 0
            for i in range(11):
                width = 22 if i == branch else 10
                if i == branch:
                    selected = start+2*slot
                tree.append((range(start+1, start+width, 2), 0, i, []))
                if i < 10:
                    separators.append(start+width+1)
                start += width+2
            cases.append((credit, selected, tree, [232]))
check(cases, [(0x35064ec, 4, 5), (0x3506bdf, 0xe4, 0xe2)])
