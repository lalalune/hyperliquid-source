"""RE-010 #3924. Complete first admission body and negative controls."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-admission-freeze"
SPEC = importlib.util.spec_from_file_location("admission_freeze_115", HERE / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class FreezeCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        cls.meta = record["object"]
        cls.table = bytes.fromhex(record["table"])
        with proof.d.NODE.open("rb") as node:
            node.seek(record["file_offset"])
            cls.target = node.read(1019)

    def test_full_body_and_callers(self):
        proof.verify()
        stats = proof.compare(self.body, self.meta, self.target, self.table)
        self.assertEqual((stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]), (987, 987))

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

    def test_iterator_tag_mode_result_and_panic(self):
        for offset in (0xaf, 0x11e, 0x221, 0x266, 0x268, 0x290, 0x2c9, 0x2e2,
                       0x353, 0x3ab, 0x3bd, 0x3d7, 0x3e4, 0x3f1):
            damaged = bytearray(self.target)
            damaged[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "placed text"):
                proof.compare(self.body, self.meta, damaged, self.table)
        with self.assertRaisesRegex(ValueError, "extent"):
            proof.compare(self.body[:-1], self.meta, self.target, self.table)

    def test_wrong_table_and_callee_symbols(self):
        for i in range(8):
            bad = deepcopy(self.meta)
            bad["relocations"][i]["symbol"] = "unrelated"
            with self.assertRaisesRegex(ValueError, "symbol"):
                proof.compare(self.body, bad, self.target, self.table)
