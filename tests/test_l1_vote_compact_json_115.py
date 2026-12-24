import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-node115-l1-vote-compact-json"
spec = importlib.util.spec_from_file_location("l1_vote_compact_json", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class L1VoteCompactJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.m, = cls.proof["models"]
        r, = cls.proof["records"]
        cls.start = r["start"]
        cls.code = cls.image.read(r["start"], r["end"] - r["start"], ".text")

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "body.bin").read_bytes().hex(), self.m["body"])
        self.assertEqual(len(self.code), 3634)

    def test_reject_changed_bytes(self):
        masked = {f["offset"]+j for f in self.m["fields"] for j in range(4)}
        self.assertEqual(len(self.code) - len(masked), 3314)
        for at in set(range(len(self.code))) - masked:
            bad = self.code[:at] + bytes([self.code[at] ^ 1]) + self.code[at+1:]
            self.assertIsNone(match(self.m, bad, self.start, self.image))

    def test_reject_shifted_operands(self):
        for f in self.m["fields"]:
            value, = struct.unpack_from("<i", self.code, f["offset"])
            bad = bytearray(self.code)
            struct.pack_into("<i", bad, f["offset"], value + 1)
            self.assertIsNone(match(dict(self.m, fields=[f], body=bytes(bad).hex()), bytes(bad), self.start, self.image), f)

    def test_reject_other_frame(self):
        models = copy.deepcopy(self.proof["models"])
        frame = bytearray.fromhex(models[0]["frame"])
        frame[len(frame)//2] ^= 1
        models[0]["frame"] = frame.hex()
        with self.assertRaises(ValueError):
            model.base.replay(models, self.image)


if __name__ == "__main__":
    unittest.main()
