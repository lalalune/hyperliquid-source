"Verify the RE-002-node115-vendored-p16-alt-instances packet against node 115."
import collections
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-alt-instances"
SHARD = ROOT / "research/byte-windows/vendored-crates-p16-alt.json"


class TestVendoredP16AltInstances115(unittest.TestCase):
    def test_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, "-B", str(PKT / "select.py"), "--verify"],
                              cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 11 windows 9911 bytes", proc.stdout)

    def test_windows_are_part_functions_and_registered_once(self):
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding="utf-8"))
        part = {int(x, 16) for x in (PKT / "functions.txt").read_text().split()}
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), index["shards"])
        holders = collections.defaultdict(list)
        for rel in [None, *index["shards"]]:
            rows = index["windows"] if rel is None else json.loads((ROOT / rel).read_text(encoding="utf-8"))["windows"]
            for w in rows:
                holders[w["start"], w["end"]].append(w)
        census = {(w["start"], w["end"]): w for w in doc["windows"]}
        for key, w in census.items():
            self.assertIn(key[0], part)
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual([h["target_body_sha256"] for h in holders[key]], [w["target_body_sha256"]], hex(key[0]))
        self.assertEqual(len(shard["windows"]), len(census))
        for w in shard["windows"]:
            expected = census[w["start"], w["end"]]["body_sha256"]
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != expected and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
                self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                                 (w["start"], w["end"], w["target_body_sha256"]))
            self.assertEqual(orig["source"]["body_sha256"], expected, w["id"])


if __name__ == "__main__":
    unittest.main()
