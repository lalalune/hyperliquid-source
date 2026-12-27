"""Offline checks of the boxed state and Arc struct drop (RE-001 3906)."""
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-boxed-state-arc-drop"
spec = importlib.util.spec_from_file_location("foundation_boxed_state_arc_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class BoxedStateArcDrop(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2e04380])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (116, 88))
        for w in c["windows"]:
            got = {x["got_slot"]: x["destination"] for x in w["callees"] if "got_slot" in x}
            self.assertEqual(got[0x64e76f8], 0x5a8c0f0)
            self.assertEqual(sorted({x["destination"] for x in w["callees"] if x["kind"] == 4}), [0x2df7710, 0x2e02d90, 0x63f0a50])

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        live = json.loads(verify.SHARD.read_text())
        live["windows"] = packet_rows(ROOT, live["windows"], PACKET.name)
        self.assertEqual(live, verify.shard(c))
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
