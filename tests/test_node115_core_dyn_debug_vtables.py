"""RE-002 #11390: core::fmt::Debug trait-object vtables registered as rust-core data windows."""
import hashlib
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-core-dyn-debug-vtables"
SHARD = "research/data-windows/dep-rust-core-dyn-debug-vtables.json"
P = runpy.run_path(str(HERE / "packet.py"))


class CoreDynDebugVtables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.shard, cls.log = P["render"]((HERE / "records.json").read_text())

    def test_committed_outputs_reproduce(self):
        saved = (HERE / "records.json").read_text()
        self.assertEqual(saved, P["as_recorded"](self.records, saved))
        # Only a user without a window may gain one; another owner or another site still differs.
        for key in ("window", "site"):
            doc = json.loads(self.records)
            next(v for g, f in zip(json.loads(saved)["data"], doc["data"]) for u, v in zip(g["users"], f["users"])
                 if u["window"])[key] = "other"
            self.assertNotEqual(saved, P["as_recorded"](json.dumps(doc), saved))
        doc = json.loads(saved)
        next(u for g in doc["data"] for u in g["users"] if u["window"]).update(window=None, component=None)
        with self.assertRaisesRegex(ValueError, "erased"):
            P["as_recorded"](self.records, json.dumps(doc))
        self.assertEqual((ROOT / SHARD).read_text(), self.shard)
        self.assertEqual((HERE / "offline.log").read_text(), self.log)

    def test_summary(self):
        summary = json.loads(self.records)["summary"]
        self.assertEqual(summary["new_windows"], 105)
        self.assertEqual(summary["new_bytes"], 3360)
        self.assertEqual(summary["already_registered"], 3)
        self.assertEqual(summary["rejected_slots"], 2)
        self.assertEqual(summary["new_by_type"], {"()": 4, "char": 3, "core::alloc::LayoutError": 3, "core::fmt::Error": 8,
                          "core::num::TryFromIntError": 22, "f64": 2, "i64": 4, "u32": 6, "u64": 48, "u8": 5})

    def test_registry_pins_and_windows(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("records.json", "probe.o"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())
        probe = (HERE / "probe.o").read_bytes()
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        windows = json.loads(self.shard)["data_windows"]
        self.assertEqual(len(windows), 105)
        for w in windows:
            src = probe[w["source"]["offset"]: w["source"]["offset"] + 32]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["target_body_sha256"])
            self.assertEqual(w["dependency"], "rust-core")
            self.assertEqual(src[24:], bytes(8))

    def test_probe_vtables_have_null_drop(self):
        raw, probes = P["probe_vtables"]()
        for pv in probes:
            self.assertEqual(len(pv["bytes"]), 32)
            self.assertEqual(pv["bytes"][:8], bytes(8))


if __name__ == "__main__":
    unittest.main()
