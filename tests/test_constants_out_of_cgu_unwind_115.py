"""RE-015 (issue 3909): node 115 unwind identity of out-of-CGU constants windows against one harness build."""

from __future__ import annotations

import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-constants-out-of-cgu-unwind"
_SPEC = importlib.util.spec_from_file_location("re015_out_of_cgu_unwind", PACKET / "unwind.py")
unwind = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(unwind)


class OutOfCguUnwindTests(unittest.TestCase):
    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_committed_cfa_programs_equal_node(self) -> None:
        rec, equal = unwind.check_committed()
        s = rec["summary"]
        self.assertEqual((s["pairs"], s["windows_paired"], s["cfa_equal"], s["pc_range_equal"], s["lsdas"]), (9, 8, 9, 9, 0))
        self.assertEqual(equal, 9)
        self.assertEqual(s["cies"], ["0xca6ed8"])


if __name__ == "__main__":
    unittest.main()
