import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-json-struct-readers"
spec = importlib.util.spec_from_file_location("json_struct_readers", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class StructReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.Image()
        cls.cases = []
        for row in cls.proof["records"]:
            code = cls.image.read(row["start"], row["end"]-row["start"], ".text")
            cls.cases.append((cls.proof["models"][row["model"]], code, row["start"]))

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        self.assertEqual(len(self.proof["records"]), 178)
        self.assertEqual(sum(r["end"]-r["start"] for r in self.proof["records"]), 433442)

    def test_names(self):
        for row in self.proof["records"]:
            role = self.proof["models"][row["model"]]["role"]
            name = re.search(r"<(?:at_[0-9a-f]+::)?(\w+) as Deserialize>", role)[1]
            self.assertRegex(row["title"], rf"^struct (variant {name}::\w+|{name})$")

    def test_callees(self):
        # Stand-ins for several types, and the visitors of the variants of one enum, share a name.
        shared = re.compile(r"^<Tree as Drop>|^<Option<Time> as|^<<<VoteGlobalAction as Deserialize>::__Visitor")
        for call in self.proof["calls"]:
            if not shared.match(call["role"]):
                self.assertEqual(len(call["targets"]), 1, call["role"])

    def test_reject_changed_bytes(self):
        for m, code, start in self.cases:
            self.assertIsNotNone(model.match(m, code, start, self.image))
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 29):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(model.match(m, bad, start, self.image))

    def test_reject_shifted_operands(self):
        for m, code, start in self.cases:
            for f in m["fields"]:
                if f.get("role") == "_Unwind_Resume":
                    continue
                value, = struct.unpack_from("<i", code, f["offset"])
                # The letter after a one-letter name may be the same one.
                rejected = []
                for by in (1, 2, 3) if len(f.get("bytes", "")) == 2 else (1,):
                    bad = bytearray(code)
                    struct.pack_into("<i", bad, f["offset"], value + by)
                    one = dict(m, fields=[f], body=bytes(bad).hex())
                    rejected.append(model.match(one, bytes(bad), start, self.image) is None)
                self.assertTrue(any(rejected), f)

    def test_reject_wrong_constants(self):
        seen = set()
        for m, code, start in self.cases:
            for f in m["fields"]:
                for key in {"bytes", "table", "words", "location"} & set(f):
                    wrong = copy.deepcopy(f)
                    if key == "location":
                        wrong["location"][1] += 1
                    elif key == "table":
                        wrong["table"][-1] += 1
                    else:
                        at = wrong if key == "bytes" else next((w for w in wrong["words"] if "bytes" in w), None)
                        if at is None:
                            wrong["words"][1]["value"] += 1
                        else:
                            at["bytes"] = f"{int(at['bytes'][:2], 16) ^ 1:02x}" + at["bytes"][2:]
                    one = dict(m, fields=[f], body=code.hex())
                    self.assertIsNotNone(model.match(one, code, start, self.image))
                    self.assertIsNone(model.match(dict(one, fields=[wrong]), code, start, self.image))
                    seen.add(key)
        self.assertEqual(seen, {"bytes", "table", "words", "location"})

    def test_reject_other_import(self):
        m, code, start = next(c for c in self.cases if any(f.get("role") == "memcpy" for f in c[0]["fields"]))
        wrong = copy.deepcopy(m)
        for f in wrong["fields"]:
            if f.get("role") == "memcpy":
                f["role"] = "memmove"
        self.assertIsNone(model.match(wrong, code, start, self.image))


if __name__ == "__main__":
    unittest.main()
