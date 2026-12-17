import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-shapes"
spec = importlib.util.spec_from_file_location("shapes", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class ShapeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = model.Target()

    def code(self, row):
        return self.target.image.read(row["start"], row["end"]-row["start"], ".text")

    def match(self, m, code, row):
        return model.match(m, code, row["start"], self.target)

    def test_population(self):
        proof, used = model.replay(self.proof["models"])
        self.assertEqual(proof, self.proof)
        self.assertEqual(used, list(range(60)))
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(proof["models"]))
        self.assertEqual(len(proof["records"]), 140)
        self.assertEqual({r["fits"] for r in proof["records"]}, {1})
        self.assertEqual(sum(r["end"]-r["start"] for r in proof["records"]), 21342)

    def test_reject_wrong_leaf_layouts_and_constants(self):
        seen = {"leaf": 0, "value": 0, "list": 0}
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            self.assertEqual(self.match(m, code, row), row["edges"])
            for i, f in enumerate(m["fields"]):
                for key in seen.keys() & f.keys():
                    seen[key] += 1
                    for word in range(1 if key == "leaf" else 0, 3 if key != "value" else 1):
                        wrong = copy.deepcopy(m)
                        if key == "value":
                            wrong["fields"][i][key] += 1
                        else:
                            wrong["fields"][i][key][word] += 8
                        if key == "leaf":
                            self.assertIsNone(self.match(wrong, code, row))
                        else:
                            with self.assertRaises(ValueError):
                                self.match(wrong, code, row)
        self.assertTrue(all(seen.values()))

    def test_option_constants_follow_the_tag(self):
        # Options hash 1 after an item and 0 without one.
        for m in self.proof["models"]:
            values = [f["value"] if "value" in f else f["list"][0]
                      for f in m["fields"] if "value" in f or "list" in f]
            self.assertEqual(set(values), {0, 1} if m["shape"] == "Option" else set())

    def test_reject_body_and_edge_changes(self):
        seen = set()
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            if (m["shape"], m["payload"]) in seen:
                continue
            seen.add((m["shape"], m["payload"]))
            masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
            for i in range(len(code)):
                if i not in masked:
                    bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                    self.assertIsNone(self.match(m, bad, row))
            for field in m["fields"]:
                bad = bytearray(code)
                value, = struct.unpack_from("<i", code, field["offset"])
                struct.pack_into("<i", bad, field["offset"], value + 1)
                with self.assertRaises(ValueError):
                    self.match(m, bytes(bad), row)
        self.assertEqual(len(seen), 7)
