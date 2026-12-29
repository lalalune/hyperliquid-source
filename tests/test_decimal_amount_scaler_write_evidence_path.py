"""write_evidence must accept a legitimate Path: Path(...) is always a
PosixPath/WindowsPath subclass instance, so an exact-type guard rejects
every real output path and the documented --out CLI can never run."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_amount_scaler_115 as tool  # noqa: E402


class _Img:
    data = bytearray()
    slots = {}


class WriteEvidencePathTests(unittest.TestCase):
    def test_legitimate_path_passes_the_guard(self):
        # A path under a regular file fails in mkdir, past the guard;
        # before the fix it raised ToolError at the guard instead.
        with tempfile.TemporaryDirectory() as td:
            blocker = Path(td) / "file"
            blocker.write_bytes(b"x")
            with self.assertRaises(OSError):
                tool.write_evidence(blocker / "out", _Img(), b"")

    def test_surrogate_and_non_path_still_refused(self):
        with self.assertRaises(tool.cpu.ToolError):
            tool.write_evidence(Path("\ud800"), _Img(), b"")
        with self.assertRaises(tool.cpu.ToolError):
            tool.write_evidence("out", _Img(), b"")


if __name__ == "__main__":
    unittest.main()
