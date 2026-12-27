"""Regression: extent-crossing relocations must be refused."""
import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-collector-cleanup-115"
sys.modules.setdefault("unwind_compare_115", types.ModuleType("unwind_compare_115"))
spec = importlib.util.spec_from_file_location("collector_build", PACKET / "build.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class FakeObject:
    def __init__(self, relocations):
        self._relocations = relocations
        self.syms = {1: ("sym", None, 0, None, None)}

    def relocations(self, sec):
        return self._relocations

    def text(self, label):
        return label

    def section_name(self, section):
        return "sec"

    def frame(self, sec, offset):
        return {"sites": []}

    def body(self, sec, offset, size):
        return bytes(size), []


class Exact(unittest.TestCase):
    def test_field_crossing_end_refused(self):
        obj = FakeObject({102: (4, 1, -4)})
        with self.assertRaisesRegex(ValueError, "crosses function extent"):
            v.extract(obj, 0, 100, 4)

    def test_field_crossing_start_refused(self):
        obj = FakeObject({98: (4, 1, -4)})
        with self.assertRaisesRegex(ValueError, "crosses function extent"):
            v.extract(obj, 0, 100, 8)


if __name__ == "__main__":
    unittest.main()
