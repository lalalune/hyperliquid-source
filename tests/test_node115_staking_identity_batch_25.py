import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-identity-batch-25"
VERIFY = PACKET / "verify.py"


class TestNode115StakingIdentityBatch25(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run(
            [sys.executable, str(VERIFY), "--static"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_manifest_and_files_exist(self):
        for name in ("probe.rs", "verify.py", "bodies.bin", "records.json", "README.md", "MANIFEST.sha256"):
            self.assertTrue((PACKET / name).is_file(), f"missing {name}")

    def test_records_zero_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(len(recs), 9)
        total = 0
        for item in recs:
            c = item["comparison"]
            self.assertEqual(c["non_relocation_difference_offsets"], [])
            self.assertTrue(c["relocation_qualified"])
            total += c["bytes"]
        self.assertEqual(total, 3411)


if __name__ == "__main__":
    unittest.main()
