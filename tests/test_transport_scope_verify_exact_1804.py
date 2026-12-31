"""Regression: duplicate compiler/shape evidence and empty reads must be refused."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace(SHA256="0" * 64))
TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-006-i3911-transport-scope-placement/verify.py")
spec = importlib.util.spec_from_file_location("transport_scope_verify", TARGET)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Exact(unittest.TestCase):
    def records(self, root, fields):
        (root / "data.json").write_text(json.dumps({"fields": fields}))
        return {"address": "0x1000",
                "relocations": {"path": "data.json", "pointer": ["fields"]}}

    def test_compiler_fields_exact(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            v.ROOT = root
            good = self.records(root, [{"offset": 0, "kind": 4, "addend": -4}])
            with self.assertRaisesRegex(ValueError, "duplicate compiler record"):
                v.compiler_fields([good, dict(good)])
            conflict = self.records(root, [{"offset": 0, "kind": 4, "type": 2, "addend": -4}])
            with self.assertRaisesRegex(ValueError, "field kind"):
                v.compiler_fields([conflict])
            missing = self.records(root, [{"offset": 0, "addend": -4}])
            with self.assertRaisesRegex(ValueError, "field kind"):
                v.compiler_fields([missing])

    def test_select_and_read_exact(self):
        shape = (100, 463, [(42, 2, -4)])
        with self.assertRaisesRegex(ValueError, "duplicate shape"):
            v.select([shape, shape, (1000, 463, []), (2000, 463, [])])
        with self.assertRaisesRegex(ValueError, "duplicate shape field"):
            v.select([(100, 463, [(42, 2, -4), (42, 2, -4)]),
                      (1000, 463, []), (2000, 463, [])])

        class Image:
            data = b"abcd"

            def _offset(self, section, addr):
                return 0

        with self.assertRaisesRegex(ValueError, "read length"):
            v.read(Image(), ".rodata", 0x1000, 0)
        self.assertIn("duplicate callee window", TARGET.read_text())


if __name__ == "__main__":
    unittest.main()
