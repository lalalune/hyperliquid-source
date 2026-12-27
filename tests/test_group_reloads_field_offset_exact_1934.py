import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-group-reloads"
spec = importlib.util.spec_from_file_location("group_reloads_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import tempfile
import unittest
from unittest.mock import patch


class FakeObject:
    syms = [("6insert", 0, 0, 0, 0)]

    def __init__(self, data):
        pass

    def functions(self):
        return [(["9liquidate17h"], 0, 0, v.SIZE)]

    def relocations(self, sec):
        return {9999: (4, 0, -4)}

    def text(self, label):
        return label

    def section_name(self, section):
        return ""


class FieldOffsetExact(unittest.TestCase):
    def test_unknown_relocation_offset_refused(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "x.rcgu.o").write_bytes(b"obj")
            with patch.object(v.uc, "Object", FakeObject):
                with self.assertRaisesRegex(ValueError, "compiler field offset"):
                    v.extract(Path(d))


if __name__ == "__main__":
    unittest.main()
