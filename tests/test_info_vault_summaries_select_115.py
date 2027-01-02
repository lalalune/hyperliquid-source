"""Node #115 vault-summary filtered clone (0x294ef80, 0x230f770, 0x5b23760): committed bodies compare, rebuild when possible."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-i3916-info-vault-summaries-select"
SHARD = ROOT / "research" / "byte-windows" / "info-vault-summaries-select.json"


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class InfoVaultSummariesSelect115Test(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))

    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        total = len(self.doc["records"])
        self.assertIn(f"{total}/{total} complete FDEs relocation-qualified", proc.stdout)
        self.assertIn(" 0 unmatched", proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuild identical", proc.stdout)

    def test_shard_windows_are_records(self):
        rows = {r["id"]: (r["start"], r["end"], r["component"]) for r in self.doc["records"]}
        windows = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        self.assertTrue(windows)
        for window in windows:
            self.assertEqual((window["start"], window["end"], window["component"]), rows[window["id"]])


if __name__ == "__main__":
    unittest.main()
