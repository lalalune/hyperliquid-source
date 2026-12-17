import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-rmp-struct-readers"
spec = importlib.util.spec_from_file_location("rmp_struct_readers", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class RmpStructReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.cases = []
        seen = set()
        for row in cls.proof["records"]:
            if row["own"] and row["model"] not in seen:
                seen.add(row["model"])
                code = cls.image.read(row["start"], row["end"]-row["start"], ".text")
                cls.cases.append((cls.proof["models"][row["model"]], code, row["start"]))

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        own = [r for r in self.proof["records"] if r["own"]]
        self.assertEqual((len(own), sum(r["end"]-r["start"] for r in own)), (1761, 910761))

    def test_titles(self):
        """The name in #115 is the one in the source, for each reader that has one."""
        titled = 0
        for row in self.proof["records"]:
            if "title" in row:
                name = row["title"].split()[-1].split("::")[0]
                self.assertRegex(self.proof["models"][row["model"]]["role"], rf"\b{name}\b")
                titled += 1
        self.assertEqual(titled, 200)

    def test_readers_have_one_place_per_area(self):
        places = {}
        for row in self.proof["records"]:
            role = self.proof["models"][row["model"]]["role"]
            if re.search(r"::any_inner::<<at_", role):
                places.setdefault((model.area(row["start"]), role), set()).add(row["start"])
        self.assertTrue(places)
        for key, found in places.items():
            self.assertEqual(len(found), 1, key)

    def test_reject_changed_bytes(self):
        for m, code, start in self.cases:
            self.assertIsNotNone(model.match(m, code, start, self.image))
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 101):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(model.match(m, bad, start, self.image))

    def test_reject_shifted_operands(self):
        for m, code, start in self.cases:
            for f in m["fields"]:
                if f.get("role") == "_Unwind_Resume":
                    continue
                value, = struct.unpack_from("<i", code, f["offset"])
                rejected = []
                # A shifted one-byte constant may still be the same letter or zero.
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
                            next(w for w in wrong["words"] if "value" in w)["value"] += 1
                        else:
                            at["bytes"] = f"{int(at['bytes'][:2], 16) ^ 1:02x}" + at["bytes"][2:]
                    one = dict(m, fields=[f], body=code.hex())
                    self.assertIsNotNone(model.match(one, code, start, self.image))
                    self.assertIsNone(model.match(dict(one, fields=[wrong]), code, start, self.image))
                    seen.add(key)
        self.assertEqual(seen, {"bytes", "table", "words", "location"})


if __name__ == "__main__":
    unittest.main()
