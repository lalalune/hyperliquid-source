"""Regression: duplicate packages / absent-vs-None fields must be refused."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-class-value-placement"
link = types.ModuleType("block_link")
def check(ok, what):
    if not ok:
        raise ValueError(what)
link.check = check
sys.modules["block_link"] = link
spec = importlib.util.spec_from_file_location("rebuild_blocks", PACKET / "rebuild_blocks.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Exact(unittest.TestCase):
    def test_duplicate_package_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp, "Cargo.lock")
            lock.write_text('[[package]]\nname = "chrono"\nversion = "0.4.38"\n'
                            'checksum = "aa"\n\n[[package]]\nname = "chrono"\n'
                            'version = "0.4.38"\nchecksum = "bb"\n')
            with self.assertRaisesRegex(ValueError, "duplicate package"):
                v.packages(lock)

    def test_absent_vs_none_field_refused(self):
        fresh = [dict(symbol="f", offset=1, kind=4, addend=-4, data=None)]
        stored = [dict(symbol="f", offset=1, kind=4, addend=-4)]
        with self.assertRaisesRegex(ValueError, "compiler field data"):
            v.compare_fields(fresh, stored, {}, {})


if __name__ == "__main__":
    unittest.main()
