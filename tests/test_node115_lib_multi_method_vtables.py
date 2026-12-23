"""RE-002 #11390: multi-slot alloc/std trait-object vtables registered as data windows."""
import hashlib
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-lib-multi-method-vtables"
SHARD = "research/data-windows/dep-lib-multi-method-vtables.json"
P = runpy.run_path(str(HERE / "packet.py"))


class LibMultiMethodVtables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.shard, cls.log = P["render"]()

    def test_committed_outputs_reproduce(self):
        self.assertEqual((HERE / "records.json").read_text(), self.records)
        self.assertEqual((ROOT / SHARD).read_text(), self.shard)
        self.assertEqual((HERE / "offline.log").read_text(), self.log)

    def test_summary(self):
        s = json.loads(self.records)["summary"]
        self.assertEqual((s["new_windows"], s["new_bytes"], s["already_registered"]), (110, 4848, 3))
        self.assertEqual(sorted(s["new_by_kind"].values()), [10, 10, 13, 29, 48])

    def test_registry_pins_and_windows(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("records.json", "probe.o", "probe-cgu1.o"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())
        for w in json.loads(self.shard)["data_windows"]:
            obj = (ROOT / w["source"]["path"]).read_bytes()
            src = obj[w["source"]["offset"]: w["source"]["offset"] + w["size"]]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["target_body_sha256"])
            self.assertIn(w["dependency"], ("rust-alloc", "rust-std"))

    def test_each_target_vtable_credited_once(self):
        addrs = [d["address"] for d in json.loads(self.records)["data"]]
        self.assertEqual(len(addrs), len(set(addrs)))

    def test_every_slot_has_a_basis(self):
        for d in json.loads(self.records)["data"]:
            self.assertTrue(all(s["basis"] for s in d["slots"]))
            self.assertEqual(len(d["slots"]), len(d["relocations"]))


if __name__ == "__main__":
    unittest.main()
