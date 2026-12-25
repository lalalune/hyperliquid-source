"""Offline checks of L1Map::split_off with a U256 key and its partition_point (RE-001 3906)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-split-off-u256"
spec = importlib.util.spec_from_file_location("foundation_split_off_u256", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SplitOffU256(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2dd20c0, 0x4de50a0, 0x24c4c30, 0x57f3400])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (3516, 3364))
        self.assertEqual([w["dependency"] for w in c["windows"]], [None, None, "rust-alloc", "rust-alloc"])

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        live_doc = json.loads(verify.SHARD.read_text())
        exp_doc = verify.shard(c)
        self.assertEqual(live_doc.get("schema_version"), exp_doc.get("schema_version"))
        self.assertEqual(len(live_doc["windows"]), len(exp_doc["windows"]))
        for live, exp in zip(live_doc["windows"], exp_doc["windows"]):
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual((live["id"], live["start"], live["end"], live["target_body_sha256"]),
                             (exp["id"], exp["start"], exp["end"], exp["target_body_sha256"]))
            self.assertEqual(orig, exp)
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            offs = [r["offset"] for r in w["relocations"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.masked_equal(body, offs, tb))
            bad = bytearray(body)
            bad[1] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), offs, tb))


if __name__ == "__main__":
    unittest.main()
