import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-vendored-p16-json-readers"
spec = importlib.util.spec_from_file_location("p16_json_readers", PACKET / "replay.py")
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
match = replay.base.match


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = replay.base.Image()
        cls.cases = []
        for row in cls.proof["records"]:
            code = cls.image.read(row["start"], row["end"]-row["start"], ".text")
            cls.cases.append((cls.proof["models"][row["model"]], code, row["start"]))

    def test_population(self):
        self.assertEqual(replay.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.image_of(self.proof["models"]))
        wanted = [int(x, 16) for x in (PACKET / "functions.txt").read_text().split()]
        self.assertEqual([r["start"] for r in self.proof["records"]], wanted)

    def test_names(self):
        for row in self.proof["records"]:
            role = self.proof["models"][row["model"]]["role"]
            kind, name = row["title"].split(" ", 1)
            self.assertEqual(kind, "struct")
            self.assertRegex(role, rf"(<<|::){name}(<[_, ]*>)? as Deserialize>")

    def test_reject_changed_bytes(self):
        for m, code, start in self.cases:
            self.assertIsNotNone(match(m, code, start, self.image))
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 17):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(match(m, bad, start, self.image))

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
                    rejected.append(match(one, bytes(bad), start, self.image) is None)
                self.assertTrue(any(rejected), f)

    def test_reject_wrong_constants(self):
        seen = set()
        for m, code, start in self.cases:
            for f in m["fields"]:
                for key in {"bytes", "table", "location"} & set(f):
                    wrong = copy.deepcopy(f)
                    if key == "location":
                        wrong["location"][1] += 1
                    elif key == "table":
                        wrong["table"][-1] += 1
                    else:
                        wrong["bytes"] = f"{int(f['bytes'][:2], 16) ^ 1:02x}" + f["bytes"][2:]
                    one = dict(m, fields=[f], body=code.hex())
                    self.assertIsNotNone(match(one, code, start, self.image))
                    self.assertIsNone(match(dict(one, fields=[wrong]), code, start, self.image))
                    seen.add(key)
        self.assertLessEqual({"bytes", "location"}, seen)

    def test_reject_other_reader(self):
        """A field may only be read by the function that its stand-in names."""
        wrong = copy.deepcopy(self.proof["models"])
        m = next(m for m in wrong if m["role"].startswith(replay.READER))
        field = next(f for f in m["fields"] if replay.readers(f.get("role", "")))
        address = str(replay.readers(field["role"]))
        field["role"] = field["role"].replace(address, str(int(address) + 16))
        with self.assertRaisesRegex(ValueError, "reader of a field"):
            replay.replay(wrong)


if __name__ == "__main__":
    unittest.main()
