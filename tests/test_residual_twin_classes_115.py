import importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-residual-twin-classes"
spec = importlib.util.spec_from_file_location("re001_residual_twin_classes", PACKET / "classes.py")
classes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(classes)


class ResidualTwinClasses115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary, cls.rows = classes.build()
        cls.summary["class_size_histogram"] = {str(k): v for k, v in cls.summary["class_size_histogram"].items()}

    def test_recorded_outputs_reproduce(self):
        self.assertEqual(self.summary, json.loads((PACKET / "summary.json").read_text()))
        self.assertEqual(self.rows, json.loads((PACKET / "twin-classes.json").read_text()))

    def test_arithmetic(self):
        s = self.summary
        self.assertEqual(s["singleton_extents"] + s["twin_member_extents"], s["residual_extents"])
        self.assertEqual(s["singleton_bytes"] + s["twin_member_bytes"], s["residual_bytes"])
        self.assertEqual(s["distinct_normalized_bodies"], s["singleton_extents"] + s["twin_classes"])
        self.assertEqual(s["residual_bytes"] - s["twin_redundant_bytes"], s["distinct_normalized_bytes"])
        self.assertEqual(sum(s["class_size_histogram"].values()), s["twin_classes"])

    def test_members_differ_only_in_masked_operands(self):
        data = (ROOT / classes.TARGET).read_bytes()
        base, off, _ = classes.text_section(data)
        md = classes.capstone.Cs(classes.capstone.CS_ARCH_X86, classes.capstone.CS_MODE_64)
        md.detail = True
        for row in self.rows[:40]:
            n = row["size"]
            bodies = [data[int(v, 16) - base + off:int(v, 16) - base + off + n] for v in row["members"]]
            norms = {classes.normalize(md, b, int(v, 16))[0] for b, v in zip(bodies, row["members"])}
            self.assertEqual(len(norms), 1, row["members"][0])
            self.assertGreater(len(set(bodies)), 0)

    def test_objdump_cross_checked_class(self):
        row = next(r for r in self.rows if "0x17c8e20" in r["members"])
        self.assertIn("0x17c97f0", row["members"])
        self.assertEqual((row["size"], len(row["members"])), (2511, 24))

    def test_normalize_masks_only_operands(self):
        md = classes.capstone.Cs(classes.capstone.CS_ARCH_X86, classes.capstone.CS_MODE_64)
        md.detail = True
        code = bytes.fromhex("e8 11223344 488b0599887766 4889c7 c3".replace(" ", ""))
        norm, ok = classes.normalize(md, code, 0x1000)
        self.assertTrue(ok)
        self.assertEqual(norm.hex(), "e800000000488b05000000004889c7c3")
        self.assertFalse(classes.normalize(md, bytes.fromhex("e81122"), 0x1000)[1])


    def test_priorities_snapshot_is_consistent(self):
        doc = json.loads((PACKET / "priorities.json").read_text())
        classes = {r["members"][0]: r for r in self.rows}
        totals = [r["total_bytes"] for r in doc["top"]]
        self.assertEqual(totals, sorted(totals, reverse=True))
        for r in doc["top"]:
            c = classes[r["first_member"]]
            self.assertEqual((r["all_members"], r["size"]), (c["members"], c["size"]))
            self.assertEqual(r["total_bytes"], r["members"] * r["size"])
        self.assertLessEqual(doc["open_classes"], doc["classes"])


if __name__ == "__main__":
    unittest.main()
