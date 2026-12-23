"""Recheck the L1Map Range<K8, V16>::next packet against node 115 0x4e18c50 without rebuilding."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1map-range-k8-v16-next"


class L1MapRangeK8V16Next(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.rows = json.loads((PACKET / "records.json").read_text())["records"]
        cls.node = cls.api["Elf"](cls.api["NODE"])
        cls.src = (PACKET / "bodies.bin").read_bytes()

    def test_copy_and_all_mutations(self):
        self.assertEqual([r["start"] for r in self.rows], list(self.api["TARGETS"]))
        for row in self.rows:
            dst = self.node.body(row["start"], self.api["LENGTH"])
            self.assertEqual(dst.hex(), row["target_hex"])
            self.assertEqual(self.api["digest"](self.src), row["source_body_sha256"])
            self.api["roles"](self.node, self.api["destinations"](dst, row["start"]), self.api["NODE_UNWRAP"])
            self.assertEqual(row["comparison"], self.api["compare"](row, self.src, dst))
            self.assertEqual(2 * len(self.src), self.api["controls"](row, self.src, dst))

    def test_wrong_kind_or_destination(self):
        row = self.rows[0]
        dst = self.node.body(row["start"], self.api["LENGTH"])
        for i, field in enumerate(row["relocations"]):
            for side in ("source_dest", "target_dest", "kind"):
                bad = copy.deepcopy(row)
                if side == "kind":
                    bad["relocations"][i]["kind"] ^= 1
                else:
                    bad[side][str(field["offset"])] += 8
                with self.subTest(side=side, i=i), self.assertRaises(ValueError):
                    self.api["compare"](bad, self.src, dst)

    def test_target_panic_locations_are_exact(self):
        for row in self.rows:
            for off, (_, _, role) in self.api["FIELDS"].items():
                if role[0] == "location":
                    self.assertEqual(self.node.location(row["target_dest"][str(off)]), role[1:])


if __name__ == "__main__":
    unittest.main()
