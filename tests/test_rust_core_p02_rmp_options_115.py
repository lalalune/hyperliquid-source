"""Recheck the node 115 Option<StarRestriction> MessagePack reader windows against the captured bytes (no compiler needed)."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-rust-core-p02-rmp-options"
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("p02_rmp_options_packet", HERE / "packet.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class RmpOptions(unittest.TestCase):
    def test_windows_and_corruption_controls(self):
        doc = json.loads((HERE / "windows.json").read_text())
        s = doc["summary"]
        self.assertEqual(packet.B.verify(), (s["windows"], s["bytes"], s["raw_equal_bytes"], s["windows"]))
        self.assertEqual(len({r["start"] for r in doc["records"]}), s["windows"])

    def test_registry_rows_follow_the_evidence(self):
        doc = json.loads((HERE / "windows.json").read_text())
        rows = {w["id"]: w for w in json.loads((ROOT / packet.B.SHARD).read_text())["windows"]}
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("windows.json", "bodies.bin"):
            self.assertEqual(pins[packet.B.REL + "/" + name], sha256((HERE / name).read_bytes()).hexdigest())
        self.assertEqual(set(rows), {r["id"] for r in doc["records"]})
        for r in doc["records"]:
            w = rows[r["id"]]
            self.assertEqual((w["start"], w["end"], w["dependency"]), (r["start"], r["end"], r["dependency"]))
            self.assertEqual("not reproduced" in w["label"], r["references"] == "open")

    def test_owner_rule(self):
        self.assertEqual(packet.B.owner("serde_core::de::impls::<impl serde_core::de::Deserialize for core::option::Option<T>>::deserialize"), "vendored-crates")
        self.assertIsNone(packet.B.owner("core::ptr::drop_in_place<star::A>"))


if __name__ == "__main__":
    unittest.main()
