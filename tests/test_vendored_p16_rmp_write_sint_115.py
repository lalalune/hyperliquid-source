"""Recheck the rmp write_sint window 0x3d50670 of part vendored-crates-p16."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-rmp-write-sint"
SHARD = ROOT / "research/byte-windows/vendored-crates-p16-rmp-write-sint.json"


class VendoredP16RmpWriteSint(unittest.TestCase):
    def run_verify(self, *args):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py"), *args], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def test_saved_body_verifies(self):
        self.assertIn("0x3d50670 2216 bytes 2153 raw equal 23 fields 0 lsda", self.run_verify())

    def test_controls_reject(self):
        self.assertIn("controls rejected: 5", self.run_verify("--controls"))

    def test_window_scope_and_owner(self):
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3d50670, 0x3d50f18)])
        self.assertEqual((shard[0]["component"], shard[0]["dependency"]), ("foundation", "vendored-crates"))
        lock = (PKT / "sv1-rmp0814/Cargo.lock").read_text()
        self.assertIn("name = \"rmp\"\nversion = \"0.8.14\"", lock)


if __name__ == "__main__":
    unittest.main()
