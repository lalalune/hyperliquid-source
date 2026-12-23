"""RE-002 #11390: core, alloc and std panic Location records registered as data windows."""
import contextlib
import hashlib
import io
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-lib-panic-locations"
SHARD = "research/data-windows/dep-lib-panic-locations.json"
P = runpy.run_path(str(HERE / "lib_locations.py"))


class LibPanicLocations115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((HERE / "records.json").read_text())
        cls.shard = json.loads((ROOT / SHARD).read_text())

    def test_every_record_raw_equal(self):
        with contextlib.redirect_stdout(io.StringIO()):
            equal, total = P["verify"]()
        self.assertEqual((equal, total), (1134, 1134))

    def test_counts(self):
        deps = {}
        for r in self.doc["records"]:
            deps[r["dependency"]] = deps.get(r["dependency"], 0) + 1
        self.assertEqual(deps, {"rust-core": 372, "rust-alloc": 377, "rust-std": 385})
        self.assertEqual(self.doc["probe_records"], 355)

    def test_shard_matches_records(self):
        ws = self.shard["data_windows"]
        self.assertEqual(len(ws), len(self.doc["records"]))
        blob = (HERE / "probe.bin").read_bytes()
        for w, r in zip(ws, self.doc["records"]):
            self.assertEqual(w["address"], int(r["address"], 16))
            self.assertEqual(w["size"], 24)
            self.assertEqual(w["dependency"], r["dependency"])
            src = blob[w["source"]["offset"]: w["source"]["offset"] + 24]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["target_body_sha256"])
        self.assertEqual(len({w["address"] for w in ws}), len(ws))

    def test_registry_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("records.json", "probe.bin"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
