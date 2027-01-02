"""Issue #3911. Check every byte of the #115 rejection encoder and its switch."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-rejection-encode"
probe = runpy.run_path(str(PACKET / "rebuild.py"))


class RejectionEncoder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.im = probe["image"]()
        cls.target = cls.im.read(probe["START"], 383)
        cls.source = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.table = cls.im.read(probe["TABLE"], 32)
        cls.obj = cls.row["object"]

    def test_complete_replay(self):
        actual = probe["measure"](self.im, self.source, self.obj)
        self.assertEqual(self.row, actual)
        metrics = actual["comparison"]
        self.assertTrue(metrics["relocation_qualified"])
        self.assertFalse(metrics["raw_equal"])
        self.assertEqual(metrics["equal_non_relocation_bytes"], 311)
        self.assertEqual(metrics["raw_equal_bytes"], 325)
        for bad in (self.source[:-1], self.source + b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                probe["check"](bad, self.target, self.obj, self.table)

    def test_no_hidden_byte_changes(self):
        for i in range(len(self.source)):
            for body in (self.source, self.target):
                changed = bytearray(body)
                changed[i] ^= 1
                args = (changed, self.target) if body is self.source else (self.source, changed)
                with self.assertRaises(ValueError, msg=f"byte {i}"):
                    probe["check"](*args, self.obj, self.table)

    def test_table_dispatch(self):
        for i in range(len(self.table)):
            table = bytearray(self.table)
            table[i] ^= 1
            with self.assertRaisesRegex(ValueError, "error dispatch"):
                probe["check"](self.source, self.target, self.obj, table)

    def test_bad_mask_and_addend(self):
        for key in ("offset", "kind", "addend"):
            for i in range(18):
                obj = copy.deepcopy(self.obj)
                obj["relocations"][i][key] += 1
                with self.assertRaises(ValueError):
                    probe["check"](self.source, self.target, obj, self.table)
