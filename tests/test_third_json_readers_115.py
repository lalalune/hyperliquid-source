import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-third-json-readers"
spec = importlib.util.spec_from_file_location("third_json_readers", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class ThirdJsonReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.cases = [(cls.proof["models"][r["model"]], cls.image.read(r["start"], r["end"]-r["start"], ".text"), r["start"])
                     for r in cls.proof["records"]]

    def test_replay(self):
        self.assertEqual(model.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(),
                         b"".join(bytes.fromhex(m["body"]) for m in self.proof["models"]))
        self.assertEqual(sum(r["end"]-r["start"] for r in self.proof["records"]), 9919)

    def test_reject_changed_bytes(self):
        for m, code, start in self.cases:
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in set(range(0, len(code), 7)) - masked:
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                self.assertIsNone(match(m, bad, start, self.image))

    def test_reject_shifted_operands(self):
        for m, code, start in self.cases:
            for f in m["fields"]:
                if f.get("role") == "_Unwind_Resume":
                    continue
                value, = struct.unpack_from("<i", code, f["offset"])
                bad = bytearray(code)
                struct.pack_into("<i", bad, f["offset"], value + 1)
                one = dict(m, fields=[f], body=bytes(bad).hex())
                self.assertIsNone(match(one, bytes(bad), start, self.image), f)

    def test_reject_other_tables(self):
        for key in ("lsda", "frame"):
            models = copy.deepcopy(self.proof["models"])
            m = next(m for m in models if key in m)
            m[key] = m[key][:-4] + f"{int(m[key][-4:-2], 16) ^ 1:02x}" + m[key][-2:]
            with self.assertRaises(ValueError):
                model.replay(models, self.image)

    def test_reject_other_struct(self):
        models = copy.deepcopy(self.proof["models"])
        for m in models:
            for f in m["fields"]:
                if bytes.fromhex(f.get("bytes", "")) == b"struct GossipConfigInner":
                    f["bytes"] = b"struct GossipConfigOuter".hex()
        with self.assertRaises(ValueError):
            model.replay(models, self.image)


if __name__ == "__main__":
    unittest.main()
