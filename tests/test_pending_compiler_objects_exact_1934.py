import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-pending-placement"
spec = importlib.util.spec_from_file_location("pending_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import json
import struct
import tempfile
import unittest
from unittest.mock import patch


class ObjectsExact(unittest.TestCase):
    def test_duplicate_compiler_object_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d)
            (src / "records.json").write_text(json.dumps(
                {"objects": [{"body": "00"}, {"body": "00"}]}))
            with patch.object(v, "SOURCE", src):
                with self.assertRaisesRegex(ValueError, "compiler objects"):
                    v.compiler()

    def test_duplicate_jump_case_refused(self):
        cases = [0, 0, 4, 8, 12]
        data = struct.pack("<5i", *[v.START + c for c in cases])
        with self.assertRaisesRegex(ValueError, "cases"):
            v.jump_table(data, 0, cases)


if __name__ == "__main__":
    unittest.main()
