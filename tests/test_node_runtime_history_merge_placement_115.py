"""RE-012 #3927. NV history merges, linked and independently decoded on #115."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-history-merge-placement"
V = runpy.run_path(str(P / "verify.py"))


class HistoryPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["U"].load_target()
        cls.record = json.loads((P / "records.json").read_bytes())
        cls.rows = cls.record["records"]

    def test_two_complete_windows(self):
        self.assertEqual(self.record["target_sha256"], V["U"].SHA256)
        self.assertEqual(self.record["resume_slot"], hex(V["context"](self.image)))
        self.assertEqual(V["windows"](self.record), json.loads(V["SHARD"].read_bytes()))
        for path, digest in self.record["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), digest)
        sim = V["H"]["x"].load_image()
        placed = bytearray()
        for i, row in enumerate(self.rows):
            raw, fields = V["H"]["target_fields"](sim, V["STARTS"][i])
            self.assertEqual(row["target_fields"], fields)
            self.assertEqual(len(fields), (16, 29)[i])
            body, stats = V["place"](self.image, row, row["unwind"])
            self.assertEqual(body, raw)
            self.assertEqual(row["raw_differences"], stats["raw_differences"])
            self.assertEqual(len(body)-len(stats["raw_differences"]), (911, 1204)[i])
            self.assertEqual(stats["fixed_equal"], (905, 1186)[i])
            self.assertEqual(len(placed), row["offset"])
            placed += body
        self.assertEqual(len(placed), 2271)
        self.assertEqual(placed, (P / "placed.bin").read_bytes())

    def test_changed_input_ir(self):
        with self.assertRaisesRegex(ValueError, "unexpected merge IR"):
            V["C"]["lower"]("define void @extend() { ret void }")

    def test_trim_and_zero_fields(self):
        for i, row in enumerate(self.rows):
            for pos in ((0x2b1, 0x2d4) if not i else (0x432, 0x454)) + tuple(
                    f[0] for f in row["references"]):
                raw = bytearray.fromhex(row["raw"])
                raw[pos] ^= 1
                with self.subTest(i=i, pos=hex(pos)), self.assertRaises(ValueError):
                    V["place"](self.image, dict(row, raw=raw.hex()), row["unwind"])

    def test_wrong_insert_and_wrong_cleanup(self):
        for i, row in enumerate(self.rows):
            other = self.rows[1-i]
            altered = copy.deepcopy(row)
            at, = [j for j, f in enumerate(row["references"]) if "12insert_entry" in f[3]]
            wrong, = [f[2] for f in other["references"] if "12insert_entry" in f[3]]
            altered["references"][at][2] = wrong
            with self.assertRaisesRegex(ValueError, "ordered bindings"):
                V["place"](self.image, altered, row["unwind"])
            altered["target_fields"][at][2] = wrong
            with self.assertRaisesRegex(ValueError, "placed history merge"):
                V["place"](self.image, altered, row["unwind"])
            with self.assertRaisesRegex(ValueError, "unwind"):
                V["place"](self.image, row, dict(row["unwind"], lsda=other["unwind"]["lsda"]))
