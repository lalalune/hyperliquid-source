import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-sets"
spec = importlib.util.spec_from_file_location("sets", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class SetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.visitors.Image()
        cls.groups = model.lists.helpers()

    def code(self, row):
        return self.image.read(row["start"], row["end"]-row["start"], ".text")

    def match(self, m, code, row):
        return model.match(m, code, row["start"], self.image, self.groups)

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        rows = self.proof["records"]
        self.assertEqual((len(rows), len(self.proof["models"])), (38, 19))
        self.assertEqual(sum(r["end"]-r["start"] for r in rows), 32991)

    def test_reject_wrong_leaf_layouts(self):
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            self.assertEqual(self.match(m, code, row), row["edges"])
            for i, f in enumerate(m["fields"]):
                for word in (1, 2) if "leaf" in f else ():
                    wrong = copy.deepcopy(m)
                    wrong["fields"][i]["leaf"][word] *= 2
                    self.assertIsNone(self.match(wrong, code, row))

    def test_reject_wrong_panic_locations(self):
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            places = [i for i, f in enumerate(m["fields"]) if "location" in f]
            # Only the tree walk can panic, at two places.
            self.assertEqual(len(places), 2 if m["receiver"] == 24 else 0)
            for i in places:
                path, line, column = m["fields"][i]["location"]
                for bad in ([path, line+1, column], [path, line, column+1],
                            [path[:-1], line, column], [path[:-1]+"x", line, column]):
                    wrong = copy.deepcopy(m)
                    wrong["fields"][i]["location"] = bad
                    with self.assertRaisesRegex(ValueError, "panic location"):
                        self.match(wrong, code, row)

    def test_reject_body_and_edge_changes(self):
        seen = set()
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            if (m["payload"], m["receiver"]) in seen:
                continue
            seen.add((m["payload"], m["receiver"]))
            masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
            for i in range(len(code)):
                if i not in masked:
                    bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                    self.assertIsNone(self.match(m, bad, row))
            for field in m["fields"]:
                bad = bytearray(code)
                value, = struct.unpack_from("<i", code, field["offset"])
                struct.pack_into("<i", bad, field["offset"], value + 8)
                with self.assertRaises((ValueError, UnicodeDecodeError)):
                    self.match(m, bytes(bad), row)
        self.assertEqual(len(seen), 4)
