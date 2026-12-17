import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-enums"
spec = importlib.util.spec_from_file_location("enums", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class EnumTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.target = model.Target()

    def code(self, row):
        return self.target.image.read(row["start"], row["end"]-row["start"], ".text")

    def match(self, m, code, row):
        """None for any refusal, so that both kinds count as one."""
        try:
            return model.match(m, code, row["start"], self.target)
        except ValueError:
            return None

    def test_population(self):
        proof, used = model.replay(self.proof["models"])
        self.assertEqual(proof, self.proof)
        self.assertEqual(used, list(range(82)))
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(proof["models"]))
        self.assertEqual(len(proof["records"]), 110)
        self.assertEqual({r["fits"] for r in proof["records"]}, {1})
        self.assertEqual(sum(r["end"]-r["start"] for r in proof["records"]), 50505)

    def test_reject_wrong_leaves_tables_and_roles(self):
        seen = set()
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            self.assertEqual(self.match(m, code, row), row["edges"])
            for i, f in enumerate(m["fields"]):
                wrong = copy.deepcopy(m)
                if "leaf" in f:
                    for word in (1, 2):
                        wrong["fields"][i]["leaf"][word] += 8
                        self.assertIsNone(self.match(wrong, code, row))
                        wrong = copy.deepcopy(m)
                    # A u64 leaf is not some other 8-byte leaf.
                    if f["leaf"][0] != "u64" and f["leaf"][1:] == [8, 8]:
                        wrong["fields"][i]["leaf"][0] = "u64"
                        self.assertIsNone(self.match(wrong, code, row))
                    seen.add("leaf")
                elif "table" in f:
                    for case in range(len(f["table"])):
                        wrong["fields"][i]["table"][case] += 1
                        self.assertIsNone(self.match(wrong, code, row))
                        wrong["fields"][i]["table"][case] -= 1
                    seen.add("table")
                elif f["role"].startswith("fields"):
                    wrong["fields"][i]["role"] = "fields 2" if f["role"] != "fields 2" else "fields 3"
                    self.assertIsNone(self.match(wrong, code, row))
                    seen.add("fields")
        self.assertEqual(seen, {"leaf", "table", "fields"})

    def test_constructors_confirm_the_slot_counts(self):
        # Visitors name the last slot; constructors allocate one more.
        counts = {}
        for row in self.proof["records"]:
            m = self.proof["models"][row["model"]]
            if m["type"] == "create":
                counts[row["start"]] = m["count"]
        relative, checked = self.target.image.relative, 0
        for row in self.proof["records"]:
            m = self.proof["models"][row["model"]]
            if "receiver" not in m:
                continue
            for p in (p for p, v in relative.items() if v == row["start"]):
                if count := counts.get(relative.get(p + 8)):
                    self.assertEqual(m["receiver"], [*self.target.image.vtable(p - 24), count])
                    checked += 1
        self.assertGreaterEqual(checked, 6)

    def test_reject_body_and_edge_changes(self):
        seen = set()
        for row in self.proof["records"]:
            m, code = self.proof["models"][row["model"]], self.code(row)
            if row["model"] in seen:
                continue
            seen.add(row["model"])
            masked = {f["offset"]+i for f in m["fields"] for i in range(4)}
            for i in range(0, len(code), 1 if len(code) < 1000 else 17):
                if i not in masked:
                    bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                    self.assertIsNone(self.match(m, bad, row))
            for field in m["fields"]:
                bad = bytearray(code)
                value, = struct.unpack_from("<i", code, field["offset"])
                struct.pack_into("<i", bad, field["offset"], value + 1)
                self.assertIsNone(self.match(m, bytes(bad), row))
        self.assertEqual(len(seen), 82)
