import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-groups"
spec = importlib.util.spec_from_file_location("groups", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class GroupTests(unittest.TestCase):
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
        self.assertEqual(len(rows), 22)
        self.assertEqual({r["count"] for r in rows}, set(range(2, 10)))
        self.assertEqual(sum(r["callers"] for r in rows), 469)

    def test_payload_class_and_count_are_distinguished(self):
        models = self.proof["models"]
        for row in self.proof["records"]:
            hits = [i for i, m in enumerate(models)
                    if model.match(m, self.code(row), row["start"], self.image) is not None]
            self.assertEqual(hits, [row["model"]])
            count = models[row["model"]]["body"].replace(
                f"48837f10{row['count']:02x}", f"48837f10{row['count']+1:02x}")
            self.assertNotEqual(count, models[row["model"]]["body"])
            wrong = {**models[row["model"]], "body": count}
            self.assertIsNone(model.match(wrong, self.code(row), row["start"], self.image))

    def test_reject_body_and_edge_changes(self):
        row = next(r for r in self.proof["records"] if r["start"] == 0x41ae280)
        m, code = self.proof["models"][row["model"]], self.code(row)
        masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
        for i in range(len(code)):
            if i not in masked:
                bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                self.assertIsNone(model.match(m, bad, row["start"], self.image))
        for field in m["fields"]:
            bad = bytearray(code)
            value, = struct.unpack_from("<i", code, field["offset"])
            struct.pack_into("<i", bad, field["offset"], value + 1)
            with self.assertRaises(ValueError):
                model.match(m, bytes(bad), row["start"], self.image)
