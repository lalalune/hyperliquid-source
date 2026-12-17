import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-json-small-map"
spec = importlib.util.spec_from_file_location("json_small_map", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class SmallMapReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.Image()
        # One row per model is enough for the corruption tests.
        cls.rows = {r["model"]: r for r in cls.proof["support"] + cls.proof["records"]}

    def code(self, row):
        return self.image.read(row["start"], row["end"]-row["start"], ".text")

    def match(self, m, code, row):
        return model.match(m, code, row["start"], self.image)

    def test_population(self):
        self.assertEqual(model.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), model.image_of(self.proof["models"]))
        self.assertEqual(len(self.proof["records"]), 487)
        self.assertEqual(sum(r["end"]-r["start"] for r in self.proof["records"]), 520568)
        self.assertEqual({r["fits"] for r in self.proof["records"]}, {1})
        self.assertEqual(sorted(self.rows), list(range(len(self.proof["models"]))))

    def test_reject_changed_bytes(self):
        for i, row in self.rows.items():
            m, code = self.proof["models"][i], self.code(row)
            self.assertIsNotNone(self.match(m, code, row))
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in range(0, len(code), 1 if len(code) < 200 else 13):
                if at not in masked:
                    bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                    self.assertIsNone(self.match(m, bad, row))

    def test_reject_shifted_operands(self):
        for i, row in self.rows.items():
            m, code = self.proof["models"][i], self.code(row)
            for f in m["fields"]:
                if "location" in f:
                    continue
                if f.get("role") == "_Unwind_Resume":
                    continue
                bad = bytearray(code)
                value, = struct.unpack_from("<i", code, f["offset"])
                struct.pack_into("<i", bad, f["offset"], value + 1)
                self.assertIsNone(self.match(m, bytes(bad), row), f)

    def test_reject_wrong_constants(self):
        seen = set()
        for i, row in self.rows.items():
            m, code = self.proof["models"][i], self.code(row)
            for n, f in enumerate(m["fields"]):
                for key in {"bytes", "table", "vtable"} & set(f):
                    wrong = copy.deepcopy(m)
                    if key == "bytes":
                        if not f["bytes"]:
                            continue
                        wrong["fields"][n]["bytes"] = f"{int(f['bytes'][:2], 16) ^ 1:02x}" + f["bytes"][2:]
                    else:
                        wrong["fields"][n][key][-1] += 1
                    self.assertIsNone(self.match(wrong, code, row))
                    seen.add(key)
        self.assertEqual(seen, {"bytes", "table", "vtable"})

    def test_open_functions_are_listed(self):
        matched = {r["start"] for r in self.proof["records"] + self.proof["support"]}
        for starts in self.proof["unmatched"].values():
            self.assertFalse(matched & set(starts))
            self.assertLessEqual(set(starts), set(self.image.fdes))


if __name__ == "__main__":
    unittest.main()
