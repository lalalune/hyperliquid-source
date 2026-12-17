import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-maps"
spec = importlib.util.spec_from_file_location("maps", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class MapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.visitors.Image()

    def code(self, row):
        return self.image.read(row["start"], row["end"]-row["start"], ".text")

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        rows = self.proof["records"]
        self.assertEqual((len(rows), len(self.proof["models"])), (139, 59))
        self.assertEqual(sum(r["end"]-r["start"] for r in rows), 132246)
        self.assertEqual(sum(r["raw_equal"] for r in rows), 123496)

    def test_reject_wrong_leaf_or_node_sizes(self):
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            self.assertEqual(model.match(m, code, row["start"], self.image), row["edges"])
            wrong = {**m, "node": [m["node"][0]+8, m["node"][1]+8]}
            self.assertIsNone(model.match(wrong, code, row["start"], self.image))
            wrong = copy.deepcopy(m)
            next(f for f in wrong["fields"] if "leaf" in f)["leaf"][1] += 8
            self.assertIsNone(model.match(wrong, code, row["start"], self.image))

    def test_reject_body_and_edge_changes(self):
        row = self.proof["records"][0]
        m, code = self.proof["models"][row["model"]], self.code(row)
        masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
        for i in range(len(code)):
            if i not in masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                self.assertIsNone(model.match(m, bad, row["start"], self.image))
        for field in m["fields"]:
            bad = bytearray(code)
            value, = struct.unpack_from("<i", code, field["offset"])
            struct.pack_into("<i", bad, field["offset"], value + 8)
            with self.assertRaises(ValueError):
                model.match(m, bytes(bad), row["start"], self.image)

    def test_node_header(self):
        far = b"\x0f\xb7\x88\xae\x04\x00\x00\x0f\xb7\x88\xac\x04\x00\x00"
        near = b"\x0f\xb7\x48\x62\x0f\xb7\x48\x60\x90\x90\x90"
        self.assertEqual(model.node(far), [1196, 1198])
        self.assertEqual(model.node(near), [96, 98])
        for bad in (b"", far[:7], far + b"\x0f\xb7\x88\xb0\x04\x00\x00"):
            with self.assertRaisesRegex(ValueError, "node header"):
                model.node(bad)
