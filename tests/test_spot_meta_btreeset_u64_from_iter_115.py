"""Recheck the BTreeSet<u64>::from_iter packet against both node 115 copies without rebuilding."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-spot-meta-btreeset-u64-from-iter"


class SpotMetaBTreeSetU64FromIter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.rows = json.loads((PACKET / "records.json").read_text())["records"]
        cls.node = cls.api["Elf"](cls.api["NODE"])
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def source(self, row):
        return self.blob[row["source_offset"]:row["source_offset"] + self.api["LENGTH"]]

    def test_both_copies_and_all_mutations(self):
        self.assertEqual([(r["start"], r["target_dest"]["79"]) for r in self.rows], [t[:2] for t in self.api["TARGETS"]])
        self.assertEqual(len(self.blob), len(self.rows) * self.api["LENGTH"])
        for row, target in zip(self.rows, self.api["TARGETS"]):
            src = self.source(row)
            dst = self.node.body(row["start"], self.api["LENGTH"])
            self.assertEqual(dst.hex(), row["target_hex"])
            self.assertEqual(self.api["digest"](src), row["source_body_sha256"])
            self.api["roles"](self.node, self.api["destinations"](dst, row["start"]), row["target_dest"]["79"], target[2])
            self.assertEqual(row["comparison"], self.api["compare"](row, src, dst))
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 480)
            self.assertEqual(2 * len(src), self.api["controls"](row, src, dst))

    def test_wrong_kind_or_destination(self):
        row = self.rows[0]
        src, dst = self.source(row), self.node.body(row["start"], self.api["LENGTH"])
        for i, field in enumerate(row["relocations"]):
            for side in ("source_dest", "target_dest", "kind"):
                bad = copy.deepcopy(row)
                if side == "kind":
                    bad["relocations"][i]["kind"] ^= 1
                else:
                    bad[side][str(field["offset"])] += 8
                with self.subTest(side=side, i=i), self.assertRaises(ValueError):
                    self.api["compare"](bad, src, dst)

    def test_target_roles_reject_swapped_collect(self):
        first, second, third = self.rows
        dest = self.api["destinations"](self.node.body(first["start"], self.api["LENGTH"]), first["start"])
        for collect, evidence in ((second["target_dest"]["79"], "spot_meta"), (first["target_dest"]["79"], "btree_iter")):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                self.api["roles"](self.node, dest, collect, evidence)
        dest = self.api["destinations"](self.node.body(third["start"], self.api["LENGTH"]), third["start"])
        with self.assertRaises(ValueError):
            self.api["roles"](self.node, dest, third["target_dest"]["79"], "spot_meta")


if __name__ == "__main__":
    unittest.main()
