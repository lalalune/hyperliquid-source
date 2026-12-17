import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-visitors"
spec = importlib.util.spec_from_file_location("visitors", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class VisitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.Image()

    def check(self, row, models=None, code=None, receivers=None, count=None):
        m = (models or self.proof["models"])[row["model"]]
        code = code or self.image.read(row["start"], row["end"]-row["start"], ".text")
        receivers = receivers or [[m["size"], m["align"]]]
        return model.match(m, code, row["start"], receivers, self.image, count or row["count"])

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        rows = self.proof["records"]
        self.assertEqual((self.proof["visitors"], len(rows)), (878, 330))
        self.assertEqual(sum(r["end"]-r["start"] for r in rows), 56454)
        self.assertEqual(sum(r["raw_equal"] for r in rows), 51268)
        self.assertEqual(len({r["edges"][-1] for r in rows}), 22)

    def test_reject_wrong_layouts(self):
        for row in self.proof["records"]:
            m = self.proof["models"][row["model"]]
            self.assertEqual(self.check(row), row["edges"])
            self.assertIsNone(self.check(row, receivers=[[m["size"]+8, m["align"]]]))
            models = copy.deepcopy(self.proof["models"])
            leaf = next(f for f in models[row["model"]]["fields"] if "vtable" in f)
            leaf["vtable"][1] += 1
            self.assertIsNone(self.check(row, models))

    def test_reject_merged_or_split_leaf_types(self):
        row = next(r for r in self.proof["records"] if len(r["edges"]) == 4)
        models = copy.deepcopy(self.proof["models"])
        leaves = [f for f in models[row["model"]]["fields"] if "vtable" in f]
        leaves[1]["vtable"] = leaves[0]["vtable"]
        self.assertIsNone(self.check(row, models))
        # Distinct compiled leaf types may not name the same descriptor.
        code = bytearray(self.image.read(row["start"], row["end"]-row["start"], ".text"))
        first, second = [f["offset"] for f in self.proof["models"][row["model"]]["fields"]][:2]
        struct.pack_into("<i", code, second, row["edges"][0] - row["start"] - second - 4)
        models = copy.deepcopy(self.proof["models"])
        leaves = [f for f in models[row["model"]]["fields"] if "vtable" in f]
        leaves[1]["vtable"][1:] = leaves[0]["vtable"][1:]
        self.assertIsNone(self.check(row, models, bytes(code)))

    def test_reject_unmasked_change_and_bad_edges(self):
        row = self.proof["records"][0]
        fields = self.proof["models"][row["model"]]["fields"]
        code = self.image.read(row["start"], row["end"]-row["start"], ".text")
        masked = {f["offset"]+i for f in fields for i in range(4)}
        for i in range(len(code)):
            if i not in masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                self.assertIsNone(self.check(row, code=bad))
        for field in fields:
            bad = bytearray(code)
            value, = struct.unpack_from("<i", code, field["offset"])
            struct.pack_into("<i", bad, field["offset"], value + 8)
            with self.assertRaises(ValueError):
                self.check(row, code=bytes(bad))
        with self.assertRaisesRegex(ValueError, "group child count"):
            self.check(row, count=row["count"]+1)
