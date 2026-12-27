"""Regression: load() must refuse weakened field records."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-class-value-placement"
sys.modules.setdefault("capstone", types.ModuleType("capstone"))
sys.modules.setdefault("unwind_compare_115", types.ModuleType("unwind_compare_115"))
spec = importlib.util.spec_from_file_location("class_value_verify", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def stage(tmp, fields, body=None):
    body = bytes(v.SIZE) if body is None else body
    models = []
    for i, start in enumerate(v.STARTS):
        models.append(dict(address=hex(start), end=hex(start + v.SIZE),
                           source_offset=i * v.SIZE,
                           body_sha256=hashlib.sha256(body).hexdigest(),
                           fields=fields))
    Path(tmp, "bodies.bin").write_bytes(body * 2)
    Path(tmp, "records.json").write_text(json.dumps({"models": models}))
    v.BASE = Path(tmp)


class Exact(unittest.TestCase):
    def test_duplicate_field_offset_refused(self):
        field = dict(offset=8, kind=4, addend=-4, symbol="f17h" + "0" * 16 + "E")
        with tempfile.TemporaryDirectory() as tmp:
            stage(tmp, [field, dict(field)])
            with self.assertRaisesRegex(ValueError, "field placeholder"):
                v.load()

    def test_duplicate_table_arms_refused(self):
        field = dict(offset=30, kind=2, addend=-4, symbol="t", table=[43, 43, 852, 1051, 640])
        with tempfile.TemporaryDirectory() as tmp:
            stage(tmp, [field])
            with self.assertRaisesRegex(ValueError, "table arms"):
                v.load()


if __name__ == "__main__":
    unittest.main()
