"""Tests for strict-fde-neighbor in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

The prev/next FDE neighbors were read as ``fdes[i - 1]`` /
``fdes[i + 1]`` with no bounds guard, and the target start/end
checks above only record failures -- they do not stop
execution. At ``i == 0`` the prev read wraps to the last FDE,
so the prev/gap checks judge the wrong record; at the last
index, or when the target is absent and bisect returns
``len(fdes)``, the next read dies with a bare IndexError
instead of a verdict. A non-interior target is now refused
explicitly. Canonical interior targets return identical
neighbors old vs new (positive control). Source is checked by
text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
FDES = [(0x1000, 0x1100), (0x1200, 0x1300), (0x1400, 0x1500)]

def old_neighbors(i):
    return FDES[i - 1], FDES[i + 1]

def new_neighbors(i):
    if not 0 < i < len(FDES) - 1:
        raise ValueError(
            "target FDE index %d of %d has no prev/next neighbor"
            % (i, len(FDES)))
    return FDES[i - 1], FDES[i + 1]

class StrictFdeNeighborTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("has no prev/next neighbor"), 1)
        self.assertEqual(src.count("if not 0 < i < len(fdes) - 1:"), 1)

    def test_interior_positive_control(self):
        self.assertEqual(old_neighbors(1), ((0x1000, 0x1100), (0x1400, 0x1500)))
        self.assertEqual(new_neighbors(1), old_neighbors(1))

    def test_first_index_no_longer_wraps(self):
        # old: prev silently wraps to the last FDE
        self.assertEqual(old_neighbors(0)[0], FDES[-1])
        with self.assertRaises(ValueError):
            new_neighbors(0)

    def test_last_and_absent_index_refused_not_indexerror(self):
        for i in (2, 3):
            with self.assertRaises(IndexError):
                old_neighbors(i)
            with self.assertRaises(ValueError):
                new_neighbors(i)

if __name__ == "__main__":
    unittest.main()
