"""Recheck the hyper-fork client connect drop windows of node #115 from the committed bodies."""
import importlib.util, json, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-hyper-fork-connect-drops"
SHARD = ROOT / "research/byte-windows/dep-vendored-hyper-fork-connect-drops.json"


def load():
    spec = importlib.util.spec_from_file_location("hfcd_census", HERE / "census.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


class HyperForkConnectDrops(unittest.TestCase):
    def test_packet_verifies(self):
        doc = load().match.verify(HERE)
        self.assertEqual(doc["window_count"], 3)
        self.assertEqual(sorted(hex(r["start"]) for r in doc["records"]), ["0x15d8e90", "0x15dbcd0", "0x16cc370"])

    def test_shard_matches_census(self):
        doc = json.loads((HERE / "census.json").read_text())
        rows = {w["start"]: w for w in json.loads(SHARD.read_text())["windows"]}
        self.assertEqual(set(rows), {r["start"] for r in doc["records"]})
        for r in doc["records"]:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"]), (r["end"], r["target_body_sha256"]))
            self.assertEqual("layout-equivalent representative" in w["label"], bool(r["reference_status"].get("callee-differs")))

    def test_registry_pins(self):
        g = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), g["shards"])


if __name__ == "__main__": unittest.main()
