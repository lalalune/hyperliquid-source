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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-constants-out-of-cgu-unwind/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'offline.log', 'ours-cfa.bin', 'records.json', 'unwind.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_committed_cfa_programs_equal_node(self) -> None:
        rec, equal, equal_mod_nops, lsda_equal = unwind.check_committed()
        s = rec["summary"]
        self.assertEqual((s["pairs"], s["windows_paired"], s["pc_range_equal"], s["lsdas"], s["lsda_bytes"]), (111, 35, 111, 14, 282))
        self.assertEqual((equal, equal_mod_nops, lsda_equal), (110, 111, 14))
        self.assertEqual((s["cfa_equal"], s["cfa_equal_mod_trailing_nops"], s["lsda_equal"]), (110, 111, 14))
        self.assertEqual(s["trailing_nop_differences"], ["0x154aa00"])
        self.assertEqual(s["cies"], ["0x103d604", "0xca6ed8"])
        self.assertEqual(len(s["unpaired"]), 3)

    def test_overlap_with_codec_unwind(self) -> None:
        old, new = unwind.overlap_with_codec_unwind()
        self.assertEqual(len(old), 23)
        self.assertEqual(new, ["0x14be160", "0x14be630", "0x14bf120", "0x14c07c0", "0x14c12b0", "0x14c1cb0", "0x14c2880", "0x15474d0", "0x154aa00", "0x1568d80", "0x564d360", "0x57d15b0"])


if __name__ == "__main__":
    unittest.main()
