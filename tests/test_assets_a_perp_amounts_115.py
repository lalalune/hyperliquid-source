"""#115 RE-004, issue 3908. Mutate in memory only."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-a-perp-amounts"
SPEC = importlib.util.spec_from_file_location("assets_a_perp_amounts", PACKET / "verify.py")
fold = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fold)


class PerpAmounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta = json.loads((PACKET / "records.json").read_text())
        cls.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.built = (PACKET / "bodies.bin").read_bytes()

    def test_complete_fdes(self):
        fold.audit(self.data, self.built, self.meta)
        self.assertEqual([r["comparison"]["raw_equal_bytes"] for r in self.meta["functions"]],
                         [465, 234, 112])

    def test_reject_register_swap(self):
        body = bytearray(self.built[:491])
        body[126] ^= 3
        row = self.meta["functions"][0]
        with self.assertRaisesRegex(ValueError, "instruction mismatch"):
            fold.check_body(fold.FOLD, body, self.data[0x37BE640:0x37BE82B],
                            row["relocations"], row["symbols"])

    def test_mask_cannot_hide_redirects(self):
        for row in self.meta["functions"]:
            va = row["start"]
            body = self.built[row["offset"]:row["offset"] + row["comparison"]["bytes"]]
            target = self.data[va-4096:row["fde"]["end"]-4096]
            for i, reloc in enumerate(row["relocations"]):
                with self.subTest(start=hex(va), offset=reloc["offset"]):
                    mutant = bytearray(target)
                    mutant[reloc["offset"]] ^= 1
                    self.assertTrue(fold.compare(body, mutant, row["relocations"])["relocation_qualified"])
                    with self.assertRaisesRegex(ValueError, "wrong target reference"):
                        fold.check_body(va, body, mutant, row["relocations"], row["symbols"])
                    names = row["symbols"].copy()
                    names[i] = "unrelated"
                    with self.assertRaisesRegex(ValueError, "wrong source reference"):
                        fold.check_body(va, body, target, row["relocations"], names)

    def test_check_all_decimal_bits(self):
        table = bytearray(self.data[fold.TABLE:fold.TABLE + 2048])
        table[-8] ^= 1
        with self.assertRaisesRegex(ValueError, "divisor digest"):
            fold.check_table(table, self.meta["table_sha256"])
        with self.assertRaisesRegex(ValueError, "divisor recurrence"):
            fold.check_table(table, fold.digest(table))
