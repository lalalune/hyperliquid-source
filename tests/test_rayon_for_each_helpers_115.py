"""Replay the rayon for_each helper bodies of RE-002-i11389-rayon-for-each-helpers against node #115 and check their windows."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
from byte_progress import load_registry

HERE = ROOT / "research/work-items/RE-002-i11389-rayon-for-each-helpers"
SIZES = {0x29F89A0: 531, 0x29F8F40: 423, 0x29FB4B0: 423, 0x29F9B70: 447, 0x29FA7C0: 447}


class RayonForEachHelpers(unittest.TestCase):
    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(HERE / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("verified 5 functions 2271 bytes", run.stdout)
        self.assertIn("controls rejected: 35", run.stdout)

    def test_slice_passes_are_mutable(self):
        lines = {}
        for m in json.loads((HERE / "records.json").read_text())["models"]:
            at = {(f["object"]["file"].rsplit("/src/", 1)[1], f["object"]["line"]) for f in m["fields"] if f.get("object", {}).get("kind") == "location"}
            lines[int(m["address"], 16)] = at
        mutable, shared = {("slice/mod.rs", 984)}, {("slice/mod.rs", 843)}
        self.assertEqual(lines, {0x29F89A0: mutable, 0x29F8F40: mutable, 0x29FB4B0: mutable, 0x29F9B70: shared, 0x29FA7C0: shared})

    def test_registered_extents(self):
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] in SIZES}
        self.assertEqual({k: w["end"] - w["start"] for k, w in rows.items()}, SIZES)
<<<<<<< HEAD
        self.assertTrue(all(packet_row(w, HERE.name)["evidence"].startswith(str(HERE.relative_to(ROOT))) for w in rows.values()))
=======
        self.assertEqual(len(packet_rows(ROOT, rows.values(), HERE.name)), len(SIZES))  # raises if this packet has no row for one
>>>>>>> origin/main


if __name__ == "__main__":
    unittest.main()
