import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-i3910-storage-owned-dir-arc-drop"
TARGET = ROOT / "artifacts/node/115/hl-node"


class StorageOwnedDirArcDrop115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        lines = [ln for ln in (PKT / "MANIFEST.sha256").read_text().splitlines() if ln.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip("*") for ln in lines}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/db/Cargo.toml', 'harness/db/src/lib.rs', 'lsda.bin', 'offline.log', 'placed.bin', 'records.json', 'verify.py'})
        for ln in lines:
            digest, rel = ln.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_records_schema_and_hashes(self) -> None:
        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(rec["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        w = rec["window"]
        self.assertEqual(w["start"], 0x1696780)
        self.assertEqual(w["end"], 0x1696867)
        self.assertEqual(w["size"], 231)
        self.assertEqual(w["non_reloc_diffs"], 0)
        self.assertEqual(w["relocations_placed"], 11)
        self.assertEqual(w["relocations_unplaced"], 3)
        self.assertEqual(len(w["relocations"]), 14)
        self.assertEqual(len(w["surviving_relocations"]), 3)
        for row in w["relocations"] + w["surviving_relocations"]:
            self.assertEqual(row["width"], 4)
        self.assertEqual(w["placed_raw_equal_bytes"], 219)
        self.assertTrue(w["lsda_exact_match"])
        self.assertEqual(hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest(), w["source_body_sha256"])
        self.assertEqual(hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest(), w["placed_body_sha256"])
        self.assertEqual(hashlib.sha256((PKT / "lsda.bin").read_bytes()).hexdigest(), w["lsda_sha256"])
        self.assertEqual(rec["source_negative_control"]["compiled_size"], 219)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_offline_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS 0x1696780..0x1696867 (231 B)", proc.stdout)
        self.assertIn("219/231 B raw-equal (94.81%)", proc.stdout)
        self.assertIn("LSDA 32/32 B exact at 0x18cfc4", proc.stdout)
        self.assertIn("NEGATIVE_CONTROLS 10/10 rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
