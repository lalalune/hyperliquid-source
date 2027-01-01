"""Offline tests for RE-011-node115-evm-lending-position-38e5d00 (0x38e5d00, 0x0811)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-node115-evm-lending-position-38e5d00"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_ID = "node115-evm-i3918-lending-38e5d00"
START = 0x38E5D00
END = 0x38E64AC

sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from byte_progress import load_registry  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class EvmLendingPosition38e5d00Test(unittest.TestCase):
    def test_manifest_covers_every_file_in_packet(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        listed = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, rel = line.split("  ", 1)
            self.assertNotIn(rel, listed)
            listed[rel] = digest
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        actual = sorted(
            str(p.relative_to(PKT))
            for p in sorted(PKT.rglob("*"))
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        self.assertEqual(sorted(listed), actual)

    def test_registry_row_and_prior_candidate(self) -> None:
        reg = load_registry(ROOT)
        row = next(w for w in reg["windows"] if w["id"] == WINDOW_ID)
        self.assertEqual((row["start"], row["end"]), (START, END))
        self.assertEqual(row["component"], "evm")
        self.assertEqual(row["comparison_mode"], "offset-aligned")
        self.assertEqual(row["source_kind"], "first-party clean-room rebuild")
        self.assertEqual(
            row["evidence"],
            "research/work-items/RE-011-node115-evm-lending-position-38e5d00/records.json",
        )
        self.assertEqual(
            row["source"]["path"],
            "research/work-items/RE-011-node115-evm-lending-position-38e5d00/bodies.bin",
        )
        self.assertEqual(row["source"]["length"], END - START)
        for rel in (row["evidence"], row["source"]["path"]):
            self.assertEqual(
                reg["evidence_sha256"].get(rel),
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                rel,
            )
        prior = row["prior_candidate"]
        self.assertEqual(prior["comparison_mode"], "extent-mismatch")
        self.assertEqual(prior["evidence"], "research/work-items/RE-011-node115-i3918-step2-b/records.json")
        self.assertEqual(prior["source"]["length"], 1974)
        self.assertEqual(prior["source"]["path"], "research/work-items/RE-011-node115-i3918-step2-b/body.bin")
        # Progress identity gate remains closed.
        progress = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        self.assertFalse(progress["components"]["evm"]["gates"]["identity"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_replaced_rows_and_verify_controls(self) -> None:
        reg = load_registry(ROOT)
        row = next(w for w in reg["windows"] if w["id"] == WINDOW_ID)
        chain = ReplacedRows(ROOT, reg)
        cmp = chain.compare(row)
        self.assertTrue(cmp["relocation_qualified"])
        self.assertEqual(cmp["non_relocation_difference_offsets"], [])
        self.assertEqual(cmp["raw_equal_bytes"], 1839)
        self.assertEqual(cmp["bytes"], 1964)
        self.assertEqual(cmp["non_relocation_bytes"], 1828)
        self.assertEqual(cmp["equal_non_relocation_bytes"], 1828)
        oldest = chain.pinned(row, lambda old: old["evidence"] == "research/work-items/RE-011-node115-i3918-step2-b/records.json")
        self.assertEqual(oldest["comparison_mode"], "extent-mismatch")
        # Negative control: dropping the relocation mask must fail.
        with self.assertRaisesRegex(AssertionError, "body differs"):
            chain.compare(dict(row, relocations=None))
        # Replay + all 8 structural + 1,828 non-reloc byte-flip controls.
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--controls"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0x38e5d00 1964 bytes 1839 raw equal 1828 non-reloc equal 34 fields 96 lsda", proc.stdout)
        self.assertIn("controls rejected: 8 structural + 1828 non-reloc byte flips", proc.stdout)


if __name__ == "__main__":
    unittest.main()
