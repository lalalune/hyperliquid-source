import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-007-i3916-clearinghouse-logic-wave1"
VERIFY_SCRIPT = PACKET_DIR / "verify.py"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import verify_packets  # noqa: E402


class TestRiskI3916ClearinghouseLogicWave1(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), "MANIFEST.sha256 missing")
        rows = verify_packets.parse_manifest(MANIFEST_PATH)
        self.assertEqual({rel for _, rel in rows}, {'README.md', 'bodies.bin', 'main.rs', 'records.json', 'stubs.rs', 'verify.py'})
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(verify_packets.digest(target), want, f"Digest mismatch for {rel}")

    def test_records_invariants(self) -> None:
        doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(doc["work_item"], "RE-007-i3916-clearinghouse-logic-wave1")
        self.assertEqual(doc["issue"], 3916)
        self.assertEqual(doc["component"], "risk")
        self.assertEqual(
            doc["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        summary = doc["summary"]
        self.assertEqual(summary["window_count"], 8)
        self.assertEqual(summary["total_bytes"], 2035)
        self.assertEqual(summary["raw_equal_bytes"], 1754)
        self.assertEqual(summary["relocation_slots"], 74)
        self.assertEqual(summary["non_relocation_diffs"], 0)
        self.assertEqual(summary["relaxations"], 0)
        self.assertEqual(len(doc["records"]), 8)
        for rec in doc["records"]:
            self.assertEqual(rec["non_relocation_bytes"], rec["equal_non_relocation_bytes"])
            self.assertEqual(rec["size"], rec["end"] - rec["start"])

    def test_live_cleanroom_double_build_and_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--double-build", "--self-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"verify.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("VERIFIED: 8/8 risk business-logic FDEs relocation-qualified", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
