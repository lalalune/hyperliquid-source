"""RE-010 #3924. Complete second admission body and negative controls."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-admission-user-class"
SPEC = importlib.util.spec_from_file_location("admission_user_class_115", HERE / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class UserClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        cls.meta = record["object"]
        cls.table = bytes.fromhex(record["table"])
        with proof.d.NODE.open("rb") as node:
            node.seek(record["file_offset"])
            cls.target = node.read(980)

    def test_full_body_and_callers(self):
        proof.verify()
        stats = proof.compare(self.body, self.meta, self.target, self.table)
        self.assertEqual((stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]), (925, 924))

    def test_masks_and_placed_operands(self):
        for i, ref in enumerate(self.meta["relocations"]):
            damaged = bytearray(self.target)
            damaged[ref["offset"]] ^= 1
            self.assertTrue(proof.d.compare(self.body, damaged, self.meta["relocations"])["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "placed text"):
                proof.compare(self.body, self.meta, damaged, self.table)
            for key in ("offset", "addend", "kind", "width"):
                bad = deepcopy(self.meta)
                bad["relocations"][i][key] += 1
                with self.assertRaisesRegex(ValueError, "field"):
                    proof.compare(self.body, bad, self.target, self.table)

    def test_both_sides_of_each_branch(self):
        for i in range(5):
            bad = deepcopy(self.meta)
            bad["table_relocations"][i][3] += 1
            with self.assertRaisesRegex(ValueError, "table entry"):
                proof.compare(self.body, bad, self.target, self.table)
            table = bytearray(self.table)
            table[i*4] ^= 1
            with self.assertRaisesRegex(ValueError, "placed table"):
                proof.compare(self.body, self.meta, self.target, table)

    def test_class_checks_and_cleanup(self):
        # Perp divisor, mixed-class tag, zero test, wallet byte, conflict and cleanup.
        for va in (0x2c20860, 0x2c208cd, 0x2c20933, 0x2c20992, 0x2c209c0, 0x2c20a74):
            damaged = bytearray(self.target)
            damaged[va - proof.START] ^= 1
            with self.assertRaisesRegex(ValueError, "placed text"):
                proof.compare(self.body, self.meta, damaged, self.table)
        with self.assertRaisesRegex(ValueError, "extent"):
            proof.compare(self.body[:-1], self.meta, self.target, self.table)
