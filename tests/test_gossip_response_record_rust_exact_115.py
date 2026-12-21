"""Exact-type tests for the gossip response record Rust composition harness."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import types
import unittest

# Load the harness with a stub oracle so importing it does not pull in
# the binary-analysis dependency chain; restore sys.modules afterwards
# so other tests in the same process see the real oracle module.
_TOOLS = Path(__file__).resolve().parents[1] / "tools"
_saved = sys.modules.get("gossip_response_record")
sys.modules["gossip_response_record"] = types.ModuleType("gossip_response_record")
try:
    _spec = importlib.util.spec_from_file_location(
        "gossip_response_record_rust", _TOOLS / "gossip_response_record_rust.py")
    harness = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(harness)
finally:
    if _saved is None:
        del sys.modules["gossip_response_record"]
    else:
        sys.modules["gossip_response_record"] = _saved


class _Bytes(bytes):
    pass


class _Str(str):
    pass


class DigestTests(unittest.TestCase):
    def test_exact_bytes_unchanged(self):
        self.assertEqual(harness.digest(b"x"),
                         hashlib.sha256(b"x").hexdigest())
        self.assertEqual(harness.digest(b""),
                         hashlib.sha256(b"").hexdigest())

    def test_non_exact_bytes_refused(self):
        for bad in (bytearray(b"x"), memoryview(b"x"), _Bytes(b"x"),
                    "x", None, 1, True):
            with self.assertRaises(ValueError):
                harness.digest(bad)


class CaseRowsTests(unittest.TestCase):
    def test_exact_rows_unchanged(self):
        text = "a\tb\tc\td\te\nf\tg\th\ti\tj\n"
        self.assertEqual(harness._case_rows(text),
                         [["a", "b", "c", "d", "e"],
                          ["f", "g", "h", "i", "j"]])

    def test_malformed_rows_refused(self):
        for bad in ("", "a\tb\n", "a\tb\tc\td\te\tEXTRA\n",
                    "a\tb\tc\td\te\n\n", "a b c d e\n"):
            with self.assertRaises(ValueError):
                harness._case_rows(bad)

    def test_non_exact_text_refused(self):
        for bad in (_Str("a\tb\tc\td\te\n"), b"a\tb\tc\td\te\n", None):
            with self.assertRaises(ValueError):
                harness._case_rows(bad)


if __name__ == "__main__":
    unittest.main()
