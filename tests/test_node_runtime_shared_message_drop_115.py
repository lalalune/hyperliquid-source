"""RE-012 #3927. Complete node #115 shared message destructor and negative controls."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-shared-message-drop"
spec = spec_from_file_location("shared_row", PACKET / "verify.py")
row = module_from_spec(spec)
spec.loader.exec_module(row)


class SharedMessageDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = row.unwind.load_target()
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.obj = cls.record["compiled"]

    def test_complete_drop(self):
        placed, record = row.compare(self.obj, self.image)
        self.assertEqual(record, self.record)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(placed, self.image.body(0x230BC90, 775))
        self.assertEqual(record["raw_comparison"]["equal_non_relocation_bytes"], 703)
        self.assertEqual(record["raw_comparison"]["raw_equal_bytes"], 711)
        self.assertEqual(len(self.obj["fields"]), 18)
        self.assertEqual([row.START+x for x in self.obj["switch"]], [
            0x230BCCE, 0x230BD2A, 0x230BF33, 0x230BCDF,
            0x230BD62, 0x230BD77, 0x230BF33, 0x230BD06,
        ])

    def test_whole_body_and_all_relocations(self):
        body = bytearray.fromhex(self.obj["body"])
        for offset in range(775):
            body[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "RELA|placed body"):
                row.compare(dict(self.obj, body=body.hex()), self.image)
            body[offset] ^= 1
        for broken in (body[:-1], body+b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                row.place(dict(self.obj, body=broken.hex()))
        for i in range(18):
            bad = deepcopy(self.obj)
            bad["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "RELA"):
                row.place(bad)

    def test_switch_and_unwind(self):
        for i in range(8):
            bad = deepcopy(self.obj)
            bad["switch"][i] += 1
            with self.assertRaisesRegex(ValueError, "switch"):
                row.compare(bad, self.image)
        for key in ("sites", "lsda", "cie", "cfa", "personality"):
            bad = deepcopy(self.obj)
            bad["frame"][key] = bad["frame"][key][:-1]
            with self.assertRaisesRegex(ValueError, "unwind"):
                row.compare(bad, self.image)

    def test_got_and_both_caller_paths(self):
        with patch.dict(self.image.slots, {0x64E4F98: self.image.slots[0x64E4FA0]}):
            with self.assertRaisesRegex(ValueError, "GOT"):
                row.context(self.image)
        original = self.image.body
        for site in (0x100, 0x4ef):
            def changed(start, length):
                data = bytearray(original(start, length))
                if start == row.CALLER:
                    data[site+1] ^= 1
                return data

            with patch.object(self.image, "body", changed), self.assertRaisesRegex(ValueError, "caller"):
                row.context(self.image)


if __name__ == "__main__":
    unittest.main()
