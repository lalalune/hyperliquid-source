"""Recheck the node 115 state-record drop glue windows against the captured bytes (no compiler needed)."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-rust-core-p02-state-drops"
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("p02_state_drops_packet", HERE / "packet.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class StateDrops(unittest.TestCase):
    def test_windows_and_corruption_controls(self):
        doc = json.loads((HERE / "windows.json").read_text())
        s = doc["summary"]
        self.assertEqual(packet.verify(), (s["windows"], s["bytes"], s["raw_equal_bytes"], s["windows"]))
        self.assertEqual(len({r["start"] for r in doc["records"]}), s["windows"])

    def test_registry_rows_follow_the_evidence(self):
        doc = json.loads((HERE / "windows.json").read_text())
        rows = {w["id"]: w for w in json.loads((ROOT / packet.SHARD).read_text())["windows"]}
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("windows.json", "bodies.bin"):
            self.assertEqual(pins[packet.REL + "/" + name], sha256((HERE / name).read_bytes()).hexdigest())
        self.assertEqual(set(rows), {r["id"] for r in doc["records"]})
        for r in doc["records"]:
            w = rows[r["id"]]
            self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
            self.assertEqual("not reproduced" in w["label"], r["references"] == "open")

    def test_contradicted_references_are_refused(self):
        def h(*rows): return {"resolution": [dict(zip(("offset", "outcome", "detail", "symbol", "field_target"), x)) for x in rows]}
        self.assertIsNone(packet.classify(h((1, "differs", "import a vs b", "b", 5))))
        self.assertIsNone(packet.classify(h((1, "differs", "callee f: length 1 vs 2", "f", 5), (9, "differs", "callee f: length 1 vs 2", "f", 6))))
        self.assertIsNone(packet.classify(h((1, "differs", "callee f: length 1 vs 2", "f", 5), (9, "differs", "callee g: length 1 vs 2", "g", 5))))
        self.assertEqual(packet.classify(h((1, "differs", "callee f: length 1 vs 2", "f", 5))), "open")
        self.assertEqual(packet.classify(h((1, "equal", "import a", "a", 5))), "equal")


if __name__ == "__main__":
    unittest.main()
