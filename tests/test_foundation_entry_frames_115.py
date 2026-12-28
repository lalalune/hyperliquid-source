"""Node #115 L1Map call pairs, cleanup paths and compiler controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-entries"
probe = runpy.run_path(str(HERE/"replay.py"))


class EntryFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {r["start"]: r for r in self.doc["rows"]}

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def change(self, address, offset, byte):
        def body(a, n):
            data = bytearray(self.image.body(a, n))
            if a == address:
                self.assertNotEqual(data[offset], byte)
                data[offset] = byte
            return bytes(data)
        return Mock(wraps=self.image, body=body, fdes=self.image.fdes)

    def test_packet(self):
        ledger, calls = self.compare()
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(calls, json.loads((HERE/"handoffs.json").read_bytes()))
        self.assertEqual(len(self.rows), 12)
        self.assertEqual(sum(len(r["body"])//2 for r in self.rows.values()), 10031)
        self.assertEqual(sum(len(r["relocations"]) for r in self.rows.values()), 130)
        self.assertEqual(len(calls), 14)
        self.assertEqual(sum(bool(c["landing_offset"]) for c in calls), 10)

    def test_wrong_digest(self):
        self.doc["target_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.compare()

    def test_entry_buffer(self):
        # Switch the second mov rdi, r12 to mov rdi, r13.
        pair = probe["PAIRS"][6]
        image = self.change(pair[0], pair[1]+7-pair[0], 0xEF)
        with self.assertRaisesRegex(ValueError, "entry buffer"):
            probe["handoff"](image, *pair)

    def test_other_flag_cleanup(self):
        first, second = probe["PAIRS"][8:10]
        with self.assertRaisesRegex(ValueError, "shared cleanup"):
            probe["handoff"](self.image, *first[:-1], second[-1])

    def test_wrong_consumer(self):
        pair = probe["PAIRS"][6]
        with self.assertRaisesRegex(ValueError, "paired calls"):
            probe["handoff"](self.image, *pair[:4], 0x3F195E0, pair[-1])

    def test_occupied_and_vacant_tags(self):
        for a, offset, byte in [(0x3CD31A0, 0x318, 2), (0x3F189F0, 0x16, 2), (0x3F189F0, 0x66, 3)]:
            with self.subTest(a=a, offset=offset), self.assertRaisesRegex(ValueError, "entry tags|lazy window"):
                probe["semantics"](self.change(a, offset, byte))

    def test_constructor_argument(self):
        with self.assertRaisesRegex(ValueError, "lazy window"):
            probe["semantics"](self.change(0x3F189F0, 0x5A, 4))

    def test_restore_high_half(self):
        for a, resume in [(0x3CE9C80, 0x3A0), (0x3CEA900, 0x3A1)]:
            with self.subTest(a=a), self.assertRaisesRegex(ValueError, "retain restoration"):
                probe["semantics"](self.change(a, resume-7, 8))

    def test_bad_field_addend(self):
        self.rows[0x3CCFA20]["addends"][0] = 0
        with self.assertRaisesRegex(ValueError, "placement differs"):
            self.compare()

    def test_fixed_byte(self):
        row = self.rows[0x3CC80A0]
        row["body"] = "cc"+row["body"][2:]
        with self.assertRaisesRegex(ValueError, "code differs"):
            self.compare()

    def test_padded_frame_not_admitted(self):
        for control in self.doc["controls"]:
            row = self.rows[control["start"]]
            with self.subTest(start=row["start"]), self.assertRaisesRegex(ValueError, "frame differs"):
                original = row.copy()
                row.update({k: control[k] for k in ("frame", "record", "fde_bytes")})
                try:
                    self.compare()
                finally:
                    row.update(original)

    def test_masked_padding_control(self):
        self.doc["controls"][0]["frame"]["cfa"] = self.rows[0x3CE9C80]["frame"]["cfa"]
        with self.assertRaisesRegex(ValueError, "padding control"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
