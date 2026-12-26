"""operands.py --check must compare the captured windows with windows.txt (139), not accept any subset."""
import collections
import importlib.util
import lzma
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-operation-variant-operands"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
spec = importlib.util.spec_from_file_location("operation_variant_operands_count", PACKET / "operands.py")
operands = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operands)


class OperandsWindowCount(unittest.TestCase):
    def test_a_dropped_window_is_refused(self):
        doc = {"target_sha256": operands.engine.SHA256,
               "windows": {"0x1000": ["b", 0, [], "sha", []]}, "nodes": {}}
        lines = [operands.HEAD]
        count = collections.Counter({"windows": 1, ("data", operands.judge.EQUAL): 1})
        with tempfile.TemporaryDirectory() as td:
            here = Path(td)
            (here / "windows.txt").write_text("0x1000\n0x2000\n")
            (here / "operands.tsv.xz").write_bytes(lzma.compress((operands.HEAD + "\n").encode()))
            with mock.patch.object(operands, "HERE", here), \
                 mock.patch.object(operands, "load", lambda: doc), \
                 mock.patch.object(operands, "registered", lambda: {0x1000: "sha"}), \
                 mock.patch.object(operands, "judged", lambda image, d: (lines, count)), \
                 mock.patch.object(operands.engine, "Image", lambda: object()):
                with self.assertRaises(Exception):
                    operands.check(lambda line: None)


if __name__ == "__main__":
    unittest.main()
