"""Recheck the RE-008 state type decoder windows against node #115."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry
from replaced_rows import ReplacedRows

PACKET = ROOT / "research/work-items/RE-008-alt-state-type-decoders"
SHARD = ROOT / "research/byte-windows/alt-state-type-decoders.json"
EXTRAS = ROOT / "research/byte-windows/alt-state-type-extras.json"
CALLEES = ROOT / "research/byte-windows/alt-state-type-callees.json"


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
        # serde_core's impls for standard types are vendored-crates in both extras.json and the shard.
        moved = {
            0x15D1D90: "<core::option::Option<f64> as serde_core::de::Deserialize>::deserialize::",
            0x1705900: "<core::marker::PhantomData<i32> as serde_core::de::DeserializeSeed>::deserialize::",
        }
        original = {w["start"]: w for w in doc["windows"]}
        for va, prefix in moved.items():
            self.assertEqual(original[va]["dependency"], "vendored-crates")
            self.assertTrue(original[va]["symbol"].startswith(prefix))
        self.assertEqual([(w["start"], w["end"], w["component"], w.get("dependency")) for w in shard["windows"]],
                         [(w["start"], w["end"], w["component"], w["dependency"]) for w in doc["windows"]])
        named = {w["start"] for w in json.loads((PACKET / "census.json").read_text(encoding="utf-8"))["windows"]}
        self.assertFalse(named & {w["start"] for w in doc["windows"]})

    def test_callees_saved_pairs(self):
        doc = json.loads((PACKET / "callees.json").read_text(encoding="utf-8"))
        run = subprocess.run([sys.executable, str(PACKET / "callees.py"), "--verify"],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", run.stdout)
        windows = {w["start"]: w for w in json.loads(CALLEES.read_text(encoding="utf-8"))["windows"]}
        self.assertFalse(windows.keys() - {w["start"] for w in doc["windows"]})
        registry = load_registry(ROOT)
        registered = {w["start"]: w for w in registry["windows"]}
        rows = ReplacedRows(ROOT, registry)
        for w in doc["windows"]:
            expected = (w["start"], w["end"], w["component"], w["dependency"],
                        None if "relocations" in w else "extent-mismatch")
            # A later packet may own a window with a better body. It keeps this row.
            row = windows.get(w["start"]) or registered[w["start"]]
            pred = lambda r: (r["start"], r["end"], r["component"], r.get("dependency"),
                              r.get("comparison_mode")) == expected
            if not pred(row) and "prior_candidate" in row and row["prior_candidate"].get("id") != row.get("id"):
                rows.compare(row)
                prior = row["prior_candidate"]
                for k in ("target", "start", "end", "target_body_sha256"):
                    self.assertEqual(row[k], prior[k])
                self.assertTrue(pred(prior), (row["id"], prior))
            else:
                rows.pinned(row, pred)
        named = {w["start"] for name in ("census.json", "extras.json")
                 for w in json.loads((PACKET / name).read_text(encoding="utf-8"))["windows"]}
        self.assertFalse(named & {w["start"] for w in doc["windows"]})

    def test_no_registry_dependency(self):
        locks = list((PACKET / "harness").glob("*/Cargo.lock"))
        self.assertTrue(locks)
        for lock in locks:
            self.assertIsNone(re.search(r'^source = "registry', lock.read_text(encoding="utf-8"), re.M), lock)


if __name__ == "__main__":
    unittest.main()
