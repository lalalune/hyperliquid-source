"""Recheck both execution-state comparator destinations without running the harness."""
import copy
import json
from pathlib import Path
import runpy
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-high-execution-set-max"


class ExecutionSetMax(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        packet = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.rows = [packet["records"][0], packet["iterator_witness"]]
        cls.node = cls.api["Image"](cls.api["NODE"])
        cls.src = [(PACKET / name).read_bytes() for name in ("bodies.bin", "iterator.bin")]
        cls.dst = {r["start"]: cls.node.body(r["start"], r["end"]) for r in cls.rows}

    def test_both_images_and_all_mutations(self):
        target = self.api["resolve"](self.node, {k: k for k in self.dst}, self.dst, 0x1680C10)
        for row, body in zip(self.rows, self.src):
            dst = self.dst[row["start"]]
            self.assertEqual(row["target_dest"], target)
            self.assertEqual(row["source_dest"]["iterator"], self.rows[1]["source_va"])
            self.assertEqual(self.api["digest"](body), row["source_body_sha256"])
            self.assertEqual(dst.hex(), row["target_hex"])
            self.assertEqual(row["comparison"], self.api["compare"](row, body, dst))
            self.assertEqual(2*len(body), self.api["controls"](row, body, dst))

    def test_wrong_kind_and_destination(self):
        for row, body in zip(self.rows, self.src):
            for i, field in enumerate(row["relocations"]):
                for side in ("source_dest", "target_dest", "kind"):
                    bad = copy.deepcopy(row)
                    if side == "kind":
                        bad["relocations"][i]["kind"] ^= 1
                    else:
                        bad[side][field["name"]] += 16
                    with self.subTest(side=side, i=i), self.assertRaises(ValueError):
                        self.api["compare"](bad, body, self.dst[row["start"]])

    def test_caller_and_tie_condition(self):
        base, site = self.api["CALLER"], self.api["SITE"]
        body = self.node.body(base, 0x4DFF979)
        self.api["caller"](body)
        for off in (1, 10, 14):
            changed = bytearray(body)
            changed[site-base+off] ^= 1
            with self.assertRaises(ValueError):
                self.api["caller"](changed)

    def test_distinct_panic_locations(self):
        path = self.api["PATH"]
        record = struct.pack("<QQII", 0, len(path), 534, 47)
        self.api["check_location"]("next", record, path)
        for name, file in (("front", path), ("next", path[:-1] + b"x")):
            with self.assertRaises(ValueError):
                self.api["check_location"](name, record, file)
