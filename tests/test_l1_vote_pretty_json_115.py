import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-node115-l1-vote-pretty-json"
spec = importlib.util.spec_from_file_location("l1_vote_pretty_json", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class L1VotePrettyJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.rows = [(cls.proof["models"][r["model"]], r["start"],
                     cls.image.read(r["start"], r["end"] - r["start"], ".text")) for r in cls.proof["records"]]

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes().hex(), "".join(m["body"] for m in self.proof["models"]))
        self.assertEqual([(s, len(c)) for _, s, c in self.rows], [(0x290fc40, 4524), (0x46cf1e0, 4744)])

    def test_reject_changed_bytes(self):
        for (m, start, code), outside in zip(self.rows, (4132, 4336)):
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            self.assertEqual(len(code) - len(masked), outside)
            for at in set(range(len(code))) - masked:
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                self.assertIsNone(match(m, bad, start, self.image))

    def test_reject_shifted_operands(self):
        for m, start, code in self.rows:
            for f in m["fields"]:
                value, = struct.unpack_from("<i", code, f["offset"])
                bad = bytearray(code)
                struct.pack_into("<i", bad, f["offset"], value + 1)
                self.assertIsNone(match(dict(m, fields=[f], body=bytes(bad).hex()), bytes(bad), start, self.image), f)

    def test_reject_other_frame(self):
        for n in range(2):
            models = copy.deepcopy(self.proof["models"])
            frame = bytearray.fromhex(models[n]["frame"])
            frame[len(frame)//2] ^= 1
            models[n]["frame"] = frame.hex()
            with self.assertRaises(ValueError):
                model.base.replay(models, self.image)

    def test_reject_exchanged_copies(self):
        a, b = copy.deepcopy(self.proof["models"])
        a["kind"], b["kind"] = b["kind"], a["kind"]
        with self.assertRaises(ValueError):
            model.base.replay([a, b], self.image)

    def test_reject_merged_field_writers(self):
        """The target has one function for `User` and one for `Address`; LLVM can merge them."""
        models = copy.deepcopy(self.proof["models"])
        for f in models[1]["fields"]:
            if "role" in f:
                f["role"] = f["role"].replace("serialize_field::<Address>", "serialize_field::<User>")
        with self.assertRaises(ValueError):
            model.base.replay(models, self.image)


if __name__ == "__main__":
    unittest.main()
