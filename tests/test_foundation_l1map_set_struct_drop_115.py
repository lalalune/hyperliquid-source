"""Offline checks of the L1Map and address-set struct drop copies (RE-001 3906)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-l1map-set-struct-drop"
spec = importlib.util.spec_from_file_location("foundation_l1map_set_struct_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SetStructDrop(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2abb930, 0x2c9f120, 0x2dfe240])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (1062, 907))
        for w in c["windows"]:
            eq = [x["callee_equal"] for x in w["callees"] if "callee_equal" in x]
            self.assertEqual((eq.count(True), eq.count(False)), (2, 4))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        live_s, want_s = json.loads(verify.SHARD.read_text()), verify.shard(c)
        self.assertEqual(live_s["schema_version"], want_s["schema_version"])
        self.assertEqual(len(live_s["windows"]), len(want_s["windows"]))
        for lw, ww in zip(live_s["windows"], want_s["windows"]):
            cur = lw
            while cur != ww and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, ww)
            self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]),
                             (ww["start"], ww["end"], ww["target_body_sha256"]))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            offs = [r["offset"] for r in w["relocations"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.masked_equal(body, offs, tb))
            bad = bytearray(body)
            bad[0] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), offs, tb))


if __name__ == "__main__":
    unittest.main()
