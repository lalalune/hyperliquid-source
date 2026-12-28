"""Tests for strict-fde-neighbor in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

The tool locates its target FDE with bisect and then read the
neighbours as prev = fdes[i - 1] / nxt = fdes[i + 1] with no bounds
guard. check() only records a failure, it does not raise, so when
the target is the first FDE prev silently wrapped to the last FDE,
and when the target is the last FDE or missing entirely nxt raised
IndexError and aborted every remaining check instead of reporting
the recorded failures. Neighbours are now guarded with a
(0x1000, 0x1000) sentinel that fails the existing prev/next tuple
and gap checks cleanly. Source is checked by AST so module-level
setup is not executed; behaviour controls run the guarded and
unguarded forms on a synthetic FDE list.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'

def unguarded_neighbor_sites(tree):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        tgt = node.targets[0]
        if not (isinstance(tgt, ast.Name) and tgt.id in ("prev", "nxt")):
            continue
        val = node.value
        if (isinstance(val, ast.Subscript) and isinstance(val.value, ast.Name)
                and val.value.id == "fdes"):
            out.append(node.lineno)
    return out

FDES = [(0x10000, 0x10100), (0x10110, 0x10200), (0x10210, 0x10300)]

def guarded(i):
    prev = FDES[i - 1] if 0 < i < len(FDES) else (0x1000, 0x1000)
    nxt = FDES[i + 1] if 0 <= i < len(FDES) - 1 else (0x1000, 0x1000)
    return prev, nxt

class StrictFdeNeighborTest(unittest.TestCase):
    def test_no_unguarded_neighbor_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(unguarded_neighbor_sites(tree), [])

    def test_positive_control_middle_neighbors_unchanged(self):
        self.assertEqual(guarded(1), (FDES[0], FDES[2]))

    def test_first_fde_prev_does_not_wrap_to_last(self):
        # The old form silently returned the last FDE.
        self.assertEqual(FDES[0 - 1], FDES[-1])
        self.assertEqual(guarded(0), ((0x1000, 0x1000), FDES[1]))

    def test_last_and_missing_fde_next_does_not_crash(self):
        with self.assertRaises(IndexError):
            FDES[2 + 1]
        with self.assertRaises(IndexError):
            FDES[3 + 1]
        self.assertEqual(guarded(2), (FDES[1], (0x1000, 0x1000)))
        self.assertEqual(guarded(3), ((0x1000, 0x1000), (0x1000, 0x1000)))

if __name__ == "__main__":
    unittest.main()
