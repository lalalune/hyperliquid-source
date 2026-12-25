"""Controls for the Box<T>::deserialize U8Deserializer windows (node 115 0x2b81720, 0x3b926b0; issue 11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-box-exchange-u8"


class BoxExchangeU8Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit, blob=None):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob)

    def test_comparison(self):
        rows = self.m["verify"](self.doc, self.blob)
        self.assertEqual(rows, [("0x2b81720", 172, 153, 0, True), ("0x3b926b0", 172, 153, 0, True)])
        for r in self.doc["records"]:
            self.assertEqual(r["frame_bytes"], 0x2800)

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["records"][0].update(raw_equal_bytes=154))
        self.rejects(lambda d: d["records"][1]["relocations"].pop())
        self.rejects(lambda d: d["records"][0].update(caller=0x180BBF1))
        self.rejects(lambda d: d["records"][1].update(component="exchange"))
        self.rejects(lambda d: d["records"].pop())
        flipped = bytearray(self.blob)
        flipped[0x20] ^= 1
        self.rejects(lambda d: None, bytes(flipped))

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/deps-box-exchange-u8.json").read_bytes())
        want_ws = self.m["windows"](self.doc)
        self.assertEqual(len(shard["windows"]), len(want_ws))
        for lw, ww in zip(shard["windows"], want_ws):
            cur = lw
            while cur != ww and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, ww)
            self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]),
                             (ww["start"], ww["end"], ww["target_body_sha256"]))
        for w in shard["windows"]:
            self.assertEqual((w["component"], w["dependency"]), ("abci", "vendored-crates"))


if __name__ == "__main__":
    unittest.main()
