import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-risk-set-margin-table-4204890"
spec = importlib.util.spec_from_file_location("risk_set_margin_rela_exact_2004", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import struct
import tempfile
import unittest
from unittest.mock import patch


class RelaExact(unittest.TestCase):
    def live(self, data, secs):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "hl-node"
            path.write_bytes(data)
            with patch.object(v, "sha", lambda data: v.SHA), \
                    patch.object(v, "sections", lambda data: secs), \
                    patch.object(v, "frame", lambda *a: None):
                return v.live(path)

    def test_duplicate_section_refused(self):
        secs = [{"name": ".text"}, {"name": ".text"}]
        with self.assertRaisesRegex(ValueError, "duplicate section name"):
            self.live(b"", secs)

    def test_duplicate_relative_slot_refused(self):
        data = bytearray(0x100000)
        hdr = 0x1000
        struct.pack_into("<ii", data, hdr + 12 + 8 * v.INDEX,
                         v.START - hdr, v.FDE - hdr)
        data[0x3000] = 0xE8
        struct.pack_into("<i", data, 0x3001, v.START - v.CALL - 5)
        slot = next(iter(v.GOT))
        struct.pack_into("<QQqQQq", data, 0x4000, slot, 8, 111, slot, 8, 222)
        secs = [
            {"name": ".eh_frame_hdr", "address": hdr, "offset": hdr,
             "size": 12 + 8 * v.INDEX + 8},
            {"name": ".eh_frame", "address": 0x2000, "offset": 0x2000, "size": 16},
            {"name": ".text", "address": v.CALL, "offset": 0x3000, "size": 16},
            {"name": ".rela.dyn", "address": 0x4000, "offset": 0x4000, "size": 48},
        ]
        with self.assertRaisesRegex(ValueError, "duplicate RELATIVE relocation slot"):
            self.live(bytes(data), secs)


if __name__ == "__main__":
    unittest.main()
