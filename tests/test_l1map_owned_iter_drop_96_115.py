"""Offline checks of the owning L1Map iterator drop copies over 96-byte rows (RE-001 3912)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3912-l1map-owned-iter-drop-96"
spec = importlib.util.spec_from_file_location("l1map_owned_iter_drop_96", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class OwnedIterDrop96(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2931d00])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (242, 210))
        for w in c["windows"]:
            eq = [x["callee_equal"] for x in w["callees"] if "callee_equal" in x]
            self.assertEqual((eq.count(True), eq.count(False)), (0, 4))  # 0x2480960 and three 0x24b2fa0 calls: stand-in callees

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertFalse(verify.SHARD.exists())
        self.assertEqual([w["start"] for w in json.loads((PACKET / "withdrawn.json").read_text())["withdrawn"]], ["0x2931d00"])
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
