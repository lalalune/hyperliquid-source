import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-fill-closed-pnl-dir-44889f0"
spec = importlib.util.spec_from_file_location("fill_pnl_2004", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import struct
import unittest
from unittest.mock import patch


class RelaExact(unittest.TestCase):
    def test_duplicate_section_refused(self):
        rows = [{"name": ".text", "v": 1}, {"name": ".text", "v": 2}]
        with patch.object(v, "sections", lambda data: rows):
            with self.assertRaisesRegex(ValueError, "duplicate section name"):
                v.sections_by_name(b"")

    def test_duplicate_relative_slot_refused(self):
        data = struct.pack("<QQqQQq", 0x1000, 8, 111, 0x1000, 8, 222)
        secs = {".rela.dyn": {"offset": 0, "size": len(data)}}
        with self.assertRaisesRegex(ValueError, "duplicate RELATIVE relocation slot"):
            v.find_rela_dyn_map(data, secs)

    def test_relative_with_symbol_and_partial_entry_refused(self):
        data = struct.pack("<QQq", 0x1000, (1 << 32) | 8, 111)
        secs = {".rela.dyn": {"offset": 0, "size": len(data)}}
        with self.assertRaisesRegex(ValueError, "RELATIVE relocation with a symbol"):
            v.find_rela_dyn_map(data, secs)
        secs = {".rela.dyn": {"offset": 0, "size": 25}}
        with self.assertRaisesRegex(ValueError, "partial .rela.dyn entry"):
            v.find_rela_dyn_map(data + bytes(24), secs)


if __name__ == "__main__":
    unittest.main()
