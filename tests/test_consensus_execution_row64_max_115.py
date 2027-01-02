"""Recheck the 64-byte execution-state row comparator packet without rebuilding the harness."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-execution-row64-max"


class ExecutionRow64Max(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.row = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"][0]
        cls.node = cls.api["Image"](cls.api["NODE"])
        cls.src = (PACKET / "bodies.bin").read_bytes()
        cls.dst = cls.node.body(cls.row["start"], cls.row["end"])

    def test_body_and_all_mutations(self):
        self.assertEqual(self.api["digest"](self.src), self.row["source_body_sha256"])
        self.assertEqual(self.dst.hex(), self.row["target_hex"])
        self.assertEqual(self.row["comparison"], self.api["compare"](self.row, self.src, self.dst))
        self.assertEqual(self.row["comparison"]["raw_difference_offsets"], [44, 45, 46, 47, 245, 246, 247])
        self.assertEqual(2 * len(self.src), self.api["controls"](self.row, self.src, self.dst))

    def test_wrong_kind_or_destination(self):
        for i, field in enumerate(self.row["relocations"]):
            for side in ("source_dest", "target_dest", "kind"):
                bad = copy.deepcopy(self.row)
                if side == "kind":
                    bad["relocations"][i]["kind"] ^= 1
                else:
                    bad[side][field["name"]] += 16
                with self.subTest(side=side, i=i), self.assertRaises(ValueError):
                    self.api["compare"](bad, self.src, self.dst)

    def test_callee_windows_registered(self):
        callees = self.api["registered_callees"]()
        self.assertEqual({k: v["start"] for k, v in callees.items()}, self.api["TARGET_DEST"])

    def test_caller_and_stride(self):
        base, site = self.api["CALLER"], self.api["SITE"]
        body = self.node.body(base, self.api["CALLER_END"])
        self.api["caller"](body)
        for off in (1, 10, 14):
            changed = bytearray(body)
            changed[site - base + off] ^= 1
            with self.assertRaises(ValueError):
                self.api["caller"](changed)


if __name__ == "__main__":
    unittest.main()
