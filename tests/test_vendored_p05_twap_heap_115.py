import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-vendored-p05-twap-heap"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


replay = load("p05_twap_heap", PACKET / "replay.py")
match = replay.base.match


class TwapHeapReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = replay.base.Image()
        row, = cls.proof["records"]
        cls.model = cls.proof["models"][row["model"]]
        cls.start = row["start"]
        cls.code = cls.image.read(row["start"], row["end"] - row["start"], ".text")

    def test_replay(self):
        self.assertEqual(replay.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.image_of(self.proof["models"]))
        self.assertEqual([(r["start"], r["end"]) for r in self.proof["records"]], [(0x1e2ebc0, 0x1e2eef6)])

    def test_reject_changed_bytes(self):
        masked = {f["offset"] + j for f in self.model["fields"] for j in range(4)}
        self.assertIsNotNone(match(self.model, self.code, self.start, self.image))
        for at in range(0, len(self.code), 7):
            if at not in masked:
                bad = self.code[:at] + bytes([self.code[at] ^ 1]) + self.code[at + 1:]
                self.assertIsNone(match(self.model, bad, self.start, self.image))

    def test_reject_shifted_calls(self):
        calls = [f for f in self.model["fields"] if f.get("role") in replay.CALLS]
        self.assertTrue(calls)
        for f in calls:
            value, = struct.unpack_from("<i", self.code, f["offset"])
            bad = bytearray(self.code)
            struct.pack_into("<i", bad, f["offset"], value + 16)
            edges = match(self.model, bytes(bad), self.start, self.image)
            self.assertTrue(edges is None or dict(edges).get(f["role"]) != replay.CALLS[f["role"]])

    def test_reject_other_callee(self):
        wrong = json.loads(json.dumps(self.proof["models"], sort_keys=True))
        replay.CALLS[next(iter(replay.CALLS))] += 16
        try:
            with self.assertRaisesRegex(ValueError, "call of"):
                replay.replay(wrong)
        finally:
            replay.CALLS[next(iter(replay.CALLS))] -= 16

    def test_shard(self):
        reg = load("p05_twap_heap_register", PACKET / "register.py")
        self.assertEqual(reg.SHARD.read_text(), json.dumps(reg.windows(), indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    unittest.main()
