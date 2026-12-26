import json
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-009-i3910-prefix-db-and-tar-complete"
REBUILD = PACKET_DIR / "rebuild.py"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import verify_packets  # noqa: E402


class TestStorageI3910PrefixDbAndTarComplete115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        entries = verify_packets.parse_manifest(MANIFEST)
        self.assertEqual({rel for _, rel in entries}, {'README.md', 'bodies.bin', 'cgu1.rs', 'cgu16.rs', 'ext.rs', 'jem_shim.rs', 'offline.log', 'rebuild.py', 'records.json'})
        for expected_sha, rel_name in entries:
            target = PACKET_DIR / rel_name
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel_name}")
            actual = sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"SHA-256 mismatch for {rel_name}")

    def test_rebuild_self_test_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REBUILD), "--self-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("SELF-TEST PASS: 6/6 storage FDEs verified (1381 B", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("'bit_flip': 6, 'reloc_shift': 6, 'bad_kind': 6, 'truncation': 6", proc.stdout)

    def test_staged_byte_windows_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REBUILD), "--staged-check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("STAGED COVERAGE PASS:", proc.stdout)
        self.assertIn("0 overlaps", proc.stdout)
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["summary"]["window_count"], 6)
        self.assertEqual(doc["summary"]["total_bytes"], 1381)
        self.assertEqual(doc["summary"]["non_relocation_diff_count"], 0)


if __name__ == "__main__":
    unittest.main()
