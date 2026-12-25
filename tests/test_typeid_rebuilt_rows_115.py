"""Replay the rows of RE-002-i11389-typeid-rebuilt-rows against node #115, recompute their TypeIds and check their windows."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry

HERE = ROOT / "research/work-items/RE-002-i11389-typeid-rebuilt-rows"
SIZES = {0x14DA3D0: 513, 0x16D0190: 513, 0x29F6E50: 513, 0x2A5F020: 918, 0x2E5EF30: 12084, 0x2E7A850: 5470}


class TypeidRebuiltRows(unittest.TestCase):
    def run_script(self, *args):
        run = subprocess.run([sys.executable, "-B", *map(str, args)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def test_replay_and_controls(self):
        out = self.run_script(HERE / "verify.py", "--controls")
        self.assertIn("verified 6 functions 20011 bytes", out)
        self.assertIn("controls rejected: 44", out)

    def test_typeids(self):
        out = self.run_script(HERE / "typeids.py")
        self.assertIn("control: 32 changed fork builds, constants still found=0", out)
        self.assertNotIn("False", out)

    def test_fork_locations(self):
        models = {int(m["address"], 16): m for m in json.loads((HERE / "records.json").read_text())["models"]}
        files = {f["node_object"]["file"] for f in models[0x2E5EF30]["fields"] if "node_object" in f}
        self.assertIn("/home/ubuntu/hl/code_Mainnet/z_vendor/hyper/src/proto/h1/role.rs", files)

    def test_registered_extents(self):
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] in SIZES}
        self.assertEqual({k: w["end"] - w["start"] for k, w in rows.items()}, SIZES)
        self.assertTrue(all(w["evidence"].startswith(str(HERE.relative_to(ROOT))) for w in rows.values()))


if __name__ == "__main__":
    unittest.main()
