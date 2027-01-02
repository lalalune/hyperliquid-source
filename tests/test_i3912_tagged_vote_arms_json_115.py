import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-i3912-tagged-vote-arms-json"
spec = importlib.util.spec_from_file_location("tagged_vote_arms_json", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class TaggedVoteArmsJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.rows = [(cls.proof["models"][r["model"]], r["start"],
                     cls.image.read(r["start"], r["end"] - r["start"], ".text")) for r in cls.proof["records"]]

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes().hex(), "".join(m["body"] for m in self.proof["models"]))
        self.assertEqual([(s, len(c)) for _, s, c in self.rows], [(0x4726ea0, 1040), (0x472b180, 862), (0x472d5c0, 1005)])

    def test_reject_changed_bytes(self):
        for m, start, code in self.rows:
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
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
        for n in range(3):
            models = copy.deepcopy(self.proof["models"])
            frame = bytearray.fromhex(models[n]["frame"])
            frame[len(frame)//2] ^= 1
            models[n]["frame"] = frame.hex()
            with self.assertRaises(ValueError):
                model.base.replay(models, self.image)

    def test_reject_exchanged_arms(self):
        a, b, c = copy.deepcopy(self.proof["models"])
        a["role"], c["role"] = c["role"], a["role"]
        with self.assertRaises(ValueError):
            model.base.replay([a, b, c], self.image)

    def test_reject_other_variant_name(self):
        for (m, start, code), name in zip(self.rows, (b"jj", b"l", b"a")):
            field, = [f for f in m["fields"] if f.get("bytes") == name.hex()]
            self.assertIsNotNone(match(m, code, start, self.image))
            other = dict(m, fields=[dict(f, bytes=b"kk"[:len(name)].hex()) if f is field else f for f in m["fields"]])
            self.assertIsNone(match(other, code, start, self.image))

    def test_locked_dependencies_are_vendored(self):
        self.assertNotIn("registry+", (PACKET / "Cargo.lock").read_text(encoding='utf-8'))


if __name__ == "__main__":
    unittest.main()
