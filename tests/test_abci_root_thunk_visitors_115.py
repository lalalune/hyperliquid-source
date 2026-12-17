import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-root-thunk-visitors"
spec = importlib.util.spec_from_file_location("thunk_visitors", PACKET / "replay.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ThunkVisitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.models = cls.proof["models"]
        cls.matcher = packet.Matcher()
        cls.image = cls.matcher.image
        cls.rows = [r for r in cls.proof["records"] if cls.models[r["model"]]["kind"] != "thunk"]

    def code(self, row):
        return self.image.read(row["start"], row["end"]-row["start"], ".text")

    def test_replay(self):
        live = packet.replay(self.models[:-1], self.models[-1], packet.sibling_rows())
        self.assertEqual(json.loads(json.dumps(live)), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), packet.image_of(self.models))

    def test_registered_windows(self):
        shard = json.loads((PACKET.parents[1] / "byte-windows/abci-root-thunk-visitors.json").read_bytes())
        rows = {(r["start"], r["end"]) for r in self.proof["records"]}
        windows = {(w["start"], w["end"]) for w in shard["windows"]}
        self.assertLessEqual(windows, rows)
        self.assertEqual((len(windows), sum(b - a for a, b in windows)), (60, 2661))
        self.assertEqual({w["component"] for w in shard["windows"]}, {"abci"})

    def test_reject_wrong_leaf_sizes(self):
        tried = 0
        for row in self.rows:
            model, code = self.models[row["model"]], self.code(row)
            self.assertEqual(self.matcher.edges(model, code, row["start"], row["receivers"]), row["edges"])
            for field in ("leaf", "vtable"):
                if any(field in f for f in model["fields"]):
                    wrong = copy.deepcopy(model)
                    next(f for f in wrong["fields"] if field in f)[field][1] += 8
                    self.assertIsNone(self.matcher.edges(wrong, code, row["start"], row["receivers"]))
                    tried += 1
        self.assertGreater(tried, 70)

    def test_reject_unmasked_change(self):
        for row in self.rows:
            model, code = self.models[row["model"]], bytearray(self.code(row))
            masked = {f["offset"]+i for f in model["fields"] for i in range(4)}
            place = next(i for i in range(len(code)//2, len(code)) if i not in masked)
            code[place] ^= 1
            self.assertIsNone(self.matcher.edges(model, bytes(code), row["start"], row["receivers"]))

    def test_receivers_equal_descriptors(self):
        behind = [r for r in self.rows if r["receivers"]]
        self.assertGreater(len(behind), 50)
        for row in behind:
            for seen in row["receivers"]:
                self.assertEqual(seen, packet.receiver(self.models[row["model"]]))

    def test_tail_jumps(self):
        bodies = {r["start"] for r in self.rows} | packet.sibling_rows()
        for row in self.proof["records"]:
            if self.models[row["model"]]["kind"] == "thunk":
                opcode, delta = struct.unpack("<Bi", self.code(row))
                self.assertEqual((opcode, row["end"] + delta), (0xE9, row["edges"][0]))
                self.assertIn(row["edges"][0], bodies)


if __name__ == "__main__":
    unittest.main()
