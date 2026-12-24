import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-i3912-grouping-pretty-json"
spec = importlib.util.spec_from_file_location("grouping_json", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class GroupingJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.rows = [(cls.proof["models"][r["model"]], r["start"],
                     cls.image.read(r["start"], r["end"] - r["start"], ".text")) for r in cls.proof["records"]]

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes().hex(), "".join(m["body"] for m in self.proof["models"]))
        self.assertEqual([(s, len(c)) for _, s, c in self.rows], [(0x4220c60, 1174)])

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
        for n in range(1):
            models = copy.deepcopy(self.proof["models"])
            frame = bytearray.fromhex(models[n]["frame"])
            frame[len(frame)//2] ^= 1
            models[n]["frame"] = frame.hex()
            with self.assertRaises(ValueError):
                model.base.replay(models, self.image)

    def test_reject_other_variant_name(self):
        (m, start, code), = self.rows
        self.assertIsNotNone(match(m, code, start, self.image))
        for name in (b"na", b"normalTpsl", b"positionTpsl", b"p"):
            field, = [f for f in m["fields"] if f.get("bytes") == name.hex()]
            other = dict(m, fields=[dict(f, bytes=(b"x" + name[1:]).hex()) if f is field else f for f in m["fields"]])
            self.assertIsNone(match(other, code, start, self.image))

    def test_locked_dependencies_are_vendored(self):
        self.assertNotIn("registry+", (PACKET / "Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
