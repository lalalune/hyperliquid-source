"""RE-005 #3907. A matching encoder body does not settle the contents of its table."""
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-005-i3907-serialization-dispatch-tables"
SHARD = "research/data-windows/serialization-dispatch-tables.json"
V = runpy.run_path(str(HERE / "verify.py"))
OBJ = V["objects"]


class DispatchTables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["elf"].load_target()
        cls.tables, cls.other = V["scan"](cls.image)
        cls.source = (HERE / "owners.bin").read_bytes()
        cls.records = json.loads((HERE / "objects.json").read_bytes())
        cls.report = json.loads((HERE / "records.json").read_bytes())

    def body(self, row):
        return self.source[row["offset"]:][:row["size"]]

    def test_replay_and_registration(self):
        placed, report = V["verify"](self.image, self.source, self.records)
        self.assertEqual(report, self.report)
        self.assertEqual(placed, (HERE / "placed.bin").read_bytes())
        self.assertEqual(report["summary"], {
            "owners": 25, "text_bytes": 23937, "raw_equal": 22216, "fixed_equal": 21937,
            "entries": 168, "distinct_blocks": 161, "literal_references": 67, "literals": 26,
            "newly_registered_bytes": 1041, "newly_registered_tables": 24,
        })
        self.assertEqual(len(self.other), 10)
        registry = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(registry["shards"].count(SHARD), 1)
        for name in ("records.json", "placed.bin", "objects.json", "owners.bin"):
            src = HERE / name
            self.assertEqual(registry["evidence_sha256"][src.relative_to(ROOT).as_posix()],
                             OBJ.digest(src.read_bytes()))
        tables = {int(x["table"], 16): (x["offset"], x["table_size"])
                  for x in report["tables"] if "offset" in x}
        literals = {int(x["address"], 16): (x["offset"], x["size"]) for x in report["literals"]}
        windows = json.loads((ROOT / SHARD).read_bytes())["data_windows"]
        self.assertEqual(len(windows), 50)
        self.assertEqual({w["address"]: (w["source"]["offset"], w["size"]) for w in windows},
                         tables | literals)
        self.assertNotIn(0x46A86C, tables)
        for w in windows:
            s = w["source"]
            self.assertEqual((w["component"], w["section"]), ("serialization", ".rodata"))
            self.assertEqual(OBJ.digest(placed[s["offset"]:][:s["length"]]), w["target_body_sha256"])
            self.assertIsNone(w["relocations"])

    def test_each_table_byte_and_literal_byte_is_compared(self):
        # Modify a private in-memory copy only. Never modify the captured file.
        image = copy.copy(self.image)
        image.data = bytearray(image.data)
        tested = set()
        for r in self.records:
            a = int(r["owner"], 16)
            ref = self.tables[a]
            off = image._offset(".rodata", ref[0])
            for i in range(4 * len(r["cells"])):
                image.data[off+i] ^= 1
                with self.assertRaisesRegex(ValueError, "jump table differs"):
                    V["check_table"](image, a, ref, self.body(r), r)
                image.data[off+i] ^= 1
                tested.add(off+i)
        self.assertEqual(len(tested), 672)
        for d in self.report["literals"]:
            va = int(d["uses"][0][0], 16)
            r, = [x for x in self.records if x["owner"] == hex(va)]
            off = image._offset(".rodata", int(d["address"], 16))
            for i in range(d["size"]):
                image.data[off+i] ^= 1
                with self.assertRaisesRegex(ValueError, "literal mismatch"):
                    V["check_literals"](image, r, self.tables[va], {})
                image.data[off+i] ^= 1
                tested.add(off+i)
        self.assertEqual(len(tested), 1113)

    def test_reject_valid_destinations_in_the_wrong_order(self):
        for r in self.records:
            a = int(r["owner"], 16)
            altered = copy.deepcopy(r)
            cells = altered["cells"]
            p, q = cells[0], next(c for c in cells[1:] if c[2] - c[0] != cells[0][2])
            # Exchange destinations and recompute both addends, keeping valid instruction boundaries.
            p[2], q[2] = q[2] - q[0] + p[0], p[2] - p[0] + q[0]
            with self.subTest(va=hex(a)), self.assertRaisesRegex(ValueError, "jump table differs"):
                V["check_table"](self.image, a, self.tables[a], self.body(r), altered)
        labels = {t["owner"]: t["block_offsets"] for t in self.report["tables"]}
        self.assertEqual(labels["0x2cd6aa0"][2:], [61] * 4)
        self.assertEqual(labels["0x5861e30"], [91, 91, 91, 110, 91, 135, 91, 100])

    def test_bad_cell_base_or_owner(self):
        for r in self.records:
            a = int(r["owner"], 16)
            ref = self.tables[a]
            body = self.body(r)
            for changed in (dict(r, lea_field=r["lea_field"]+1), dict(r, cells=r["cells"][1:]),
                            dict(r, cells=[[0, 0, len(body)]] + r["cells"][1:])):
                with self.assertRaises(ValueError):
                    V["check_table"](self.image, a, ref, body, changed)
            bad = bytes([body[0] ^ 1]) + body[1:]
            with self.assertRaisesRegex(ValueError, "other owner bytes"):
                V["check_table"](self.image, a, ref, bad, dict(r, sha256=OBJ.digest(bad)))

    def test_fresh_wrong_msg_bound_survives_code_and_table_checks(self):
        # This change only affects the diagnostic's allowed tag range.
        va = 0x2B6AEA0
        row, = [r for r in self.records if r["owner"] == hex(va)]
        module = OBJ.load(HERE.parent / (OBJ.SER + "msg/rebuild.py"))
        (ROOT / "work").mkdir(exist_ok=True)
        for control in (None, "range"):
            with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
                OBJ.keep(module, Path(tmp))
                module.build(control)
                code, candidate = OBJ.facts("msg", Path(tmp))[va]
            self.assertEqual(code, self.body(row))
            self.assertEqual(candidate["cells"], row["cells"])
            V["check_table"](self.image, va, self.tables[va], code, candidate)
            if control:
                with self.assertRaisesRegex(ValueError, "literal mismatch"):
                    V["check_literals"](self.image, candidate, self.tables[va], {})
            else:
                self.assertEqual(dict(candidate, offset=row["offset"]), row)
                V["check_literals"](self.image, candidate, self.tables[va], {})


if __name__ == "__main__":
    unittest.main()
