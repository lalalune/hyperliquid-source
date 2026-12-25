import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-register-asset2-content"
spec = importlib.util.spec_from_file_location("register_asset2_content", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class RegisterAsset2ContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.m, = cls.proof["models"]
        r, = cls.proof["records"]
        cls.start = r["start"]
        cls.code = cls.image.read(r["start"], r["end"] - r["start"], ".text")

    def rejects(self, change):
        models = copy.deepcopy(self.proof["models"])
        change(models[0])
        with self.assertRaises(ValueError):
            model.base.replay(models, self.image)

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "body.bin").read_bytes().hex(), self.m["body"])
        self.assertEqual((self.start, len(self.code)), (0x46afc60, 1753))

    def test_registered_without_mismatch(self):
        shard = json.loads((ROOT / "research/byte-windows/assets-p02.json").read_bytes())["windows"]
        w, = [w for w in shard if w["start"] == self.start]
        self.assertNotIn("comparison_mode", w)
        self.assertEqual((w["component"], w["source"]["length"]), ("action-wire", 1753))

    def test_reject_changed_bytes(self):
        masked = {f["offset"]+j for f in self.m["fields"] for j in range(4)}
        self.assertEqual(len(self.code) - len(masked), 1569)
        for at in set(range(len(self.code))) - masked:
            bad = self.code[:at] + bytes([self.code[at] ^ 1]) + self.code[at+1:]
            self.assertIsNone(match(self.m, bad, self.start, self.image))

    def test_reject_shifted_operands(self):
        for f in self.m["fields"]:
            value, = struct.unpack_from("<i", self.code, f["offset"])
            bad = bytearray(self.code)
            struct.pack_into("<i", bad, f["offset"], value + 1)
            found = match(dict(self.m, fields=[f], body=bytes(bad).hex()), bytes(bad), self.start, self.image)
            if f.get("role") == "_Unwind_Resume":
                # An entry of the PLT has no frame record; its address is compared with the recorded one.
                place, = [c["target"] for c in self.proof["calls"] if c["role"] == f["role"]]
                self.assertEqual(found, [(f["role"], place + 1)])
            else:
                self.assertIsNone(found, f)

    def test_reject_other_tables(self):
        def flip(key):
            def change(m):
                data = bytearray.fromhex(m[key])
                data[len(data)//2] ^= 1
                m[key] = data.hex()
            return change
        self.rejects(flip("frame"))
        self.rejects(flip("lsda"))

    def test_reject_other_order_of_margin_modes(self):
        """The earlier rebuild had the variants in this order; its instructions are the same."""
        def change(m):
            f, = [f for f in m["fields"] if "words" in f]
            f["words"].reverse()
        self.rejects(change)

    def test_reject_exchanged_copies(self):
        def change(m):
            at, = [a for a, (_, n) in m["copies"].items() if n == 0][:1]
            m["copies"][at][1] = 1
        self.rejects(change)


if __name__ == "__main__":
    unittest.main()
