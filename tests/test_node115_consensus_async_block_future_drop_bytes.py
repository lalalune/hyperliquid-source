import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-async-block-future-drop-bytes"
IDS = {
    "node115-fp-re008-async-block-future-drop-5a5c2e0": (0x5a5c2e0, 0x5a5c3e5),
}


class AsyncBlockFutureDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("async_block_future_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        cmps = mod.check()
        self.assertEqual([(c["bytes"], c["relocation_bytes"]) for c in cmps], [(261, 60)])
        for c in cmps:
            self.assertEqual(c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], list(IDS.values()))
        self.assertEqual([len(r["direct_callers"]) for r in recs], [8])
        controls = {c["name"]: c for c in recs[0]["controls"]}
        self.assertTrue(controls["codegen-units=4"]["comparison"]["relocation_qualified"])
        self.assertEqual(controls["codegen-units=1"]["source_length"], 512)
        self.assertEqual(controls["feature asyncfn: outer as an async fn"]["source_length"], 266)
        dest = [d.get("direct_call") for d in recs[0]["target_relocation_destinations"]]
        self.assertTrue({0x5a4e6a0, 0x5a56e20, 0x5a59800} <= set(dest))

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg["windows"] if w["id"] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (start, end, "consensus"))


if __name__ == "__main__":
    unittest.main()
