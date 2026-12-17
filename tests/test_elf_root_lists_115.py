import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-lists"
spec = importlib.util.spec_from_file_location("lists", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class ListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.visitors.Image()
        cls.groups = model.helpers()

    def code(self, row):
        return self.image.read(row["start"], row["end"]-row["start"], ".text")

    def match(self, m, code, row):
        return model.match(m, code, row["start"], self.image, self.groups)

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        rows = self.proof["records"]
        self.assertEqual((len(rows), len(self.proof["models"])), (63, 37))
        self.assertEqual(sum(r["end"]-r["start"] for r in rows), 34578)

    def test_reject_wrong_leaf_layouts(self):
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            self.assertEqual(self.match(m, code, row), row["edges"])
            for i, f in enumerate(m["fields"]):
                for word in (1, 2) if "leaf" in f else ():
                    wrong = copy.deepcopy(m)
                    wrong["fields"][i]["leaf"][word] *= 2
                    self.assertIsNone(self.match(wrong, code, row))

    def test_helper_child_count(self):
        seen = 0
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            calls = [e for f, e in zip(m["fields"], row["edges"]) if f.get("role") == "group"]
            # Small payloads inline the two-child helper.
            self.assertEqual(len(calls), m["payload"] == "large")
            for dest in calls:
                seen += 1
                wrong = {**self.groups, dest: ("large", m["count"] + 1)}
                with self.assertRaisesRegex(ValueError, "group child count"):
                    model.match(m, code, row["start"], self.image, wrong)
        self.assertEqual(seen, 51)

    def test_reject_body_and_edge_changes(self):
        for start in (0x3D671B0, 0x229FEA0, 0x46A1070):
            row = next(r for r in self.proof["records"] if r["start"] == start)
            m, code = self.proof["models"][row["model"]], self.code(row)
            masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
            for i in range(len(code)):
                if i not in masked:
                    bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                    self.assertIsNone(self.match(m, bad, row))
            for field in m["fields"]:
                bad = bytearray(code)
                value, = struct.unpack_from("<i", code, field["offset"])
                struct.pack_into("<i", bad, field["offset"], value + 8)
                with self.assertRaises(ValueError):
                    self.match(m, bytes(bad), row)
