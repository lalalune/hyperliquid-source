"""Recheck the RE-008 state type decoder windows against node #115."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-008-alt-state-type-decoders"
SHARD = ROOT / "research/byte-windows/alt-state-type-decoders.json"
EXTRAS = ROOT / "research/byte-windows/alt-state-type-extras.json"


class StateTypeDecoders(unittest.TestCase):
    def test_saved_bodies_and_corruption_controls(self):
        doc = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        run = subprocess.run([sys.executable, str(PACKET / "census.py"), "--verify"],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", run.stdout)

    def test_shard_is_the_census(self):
        doc = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard["windows"]],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])

    def test_extras_saved_bodies_and_corruption_controls(self):
        doc = json.loads((PACKET / "extras.json").read_text(encoding="utf-8"))
        run = subprocess.run([sys.executable, str(PACKET / "extras.py"), "--verify"],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", run.stdout)

    def test_extras_shard_is_extras_json_and_disjoint(self):
        doc = json.loads((PACKET / "extras.json").read_text(encoding="utf-8"))
        shard = json.loads(EXTRAS.read_text(encoding="utf-8"))
        # The archived census groups these two serde_core implementations by receiver type.
        moved = {
            0x15D1D90: "<core::option::Option<f64> as serde_core::de::Deserialize>::deserialize::",
            0x1705900: "<core::marker::PhantomData<i32> as serde_core::de::DeserializeSeed>::deserialize::",
        }
        original = {w["start"]: w for w in doc["windows"]}
        for va, prefix in moved.items():
            self.assertEqual(original[va]["dependency"], "rust-core")
            self.assertTrue(original[va]["symbol"].startswith(prefix))
        self.assertEqual([(w["start"], w["end"], w["component"], w.get("dependency")) for w in shard["windows"]],
                         [(w["start"], w["end"], w["component"],
                           "vendored-crates" if w["start"] in moved else w["dependency"]) for w in doc["windows"]])
        named = {w["start"] for w in json.loads((PACKET / "census.json").read_text(encoding="utf-8"))["windows"]}
        self.assertFalse(named & {w["start"] for w in doc["windows"]})

    def test_no_registry_dependency(self):
        locks = list((PACKET / "harness").glob("*/Cargo.lock"))
        self.assertTrue(locks)
        for lock in locks:
            self.assertIsNone(re.search(r'^source = "registry', lock.read_text(encoding="utf-8"), re.M), lock)


if __name__ == "__main__":
    unittest.main()
