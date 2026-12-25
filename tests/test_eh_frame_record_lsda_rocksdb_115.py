import pathlib
import struct
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import cf_data_validate_options115 as m1  # noqa: E402
import check_compression_supported115 as m2  # noqa: E402
import set_db_options115 as m3  # noqa: E402
import switch_memtable115 as m4  # noqa: E402


class TestEhFrameRecordAndLsda(unittest.TestCase):
    def test_eh_frame_va_readelf_low_idx_and_4byte_terminator(self):
        # Section at file off=0x100 but VA=0x5000 (VA != off!), index < 10 ("[ 9]")
        # Record 0: CIE (length=8, cie=0)
        cie = struct.pack("<III", 8, 0, 0)
        # Record 1: FDE at i=12: field_va = 0x5000 + 12 + 8 = 0x5014; target = 0x6014 -> disp = 0x1000
        # aug_len=4, lsda_disp=0x200 -> lsda_va = 0x5014 + 9 + 0x200 = 0x521d
        fde_body = struct.pack("<IiIBi", 16, 0x1000, 0x80, 4, 0x200)
        fde = struct.pack("<I", len(fde_body)) + fde_body
        # Trailing 4-byte zero terminator (NOT 8 bytes)
        eh = cie + fde + struct.pack("<I", 0)
        data = b"\x00" * 0x100 + eh
        fake_readelf = f"  [ 9] .eh_frame PROGBITS 0000000000005000 000100 {len(eh):06x} 00 A 0 0 8\n".encode()

        for mod in (m1, m2, m3, m4):
            with mock.patch.object(mod, "_bin_path", return_value="fake"), mock.patch.object(mod.subprocess, "check_output", return_value=fake_readelf):
                rec = mod._eh_frame_record(data, 0x6014)
                self.assertEqual(rec, (12, len(fde_body), 0x80, 4, 0x521D), mod.__name__)
                # Missing target must cleanly hit 4-byte terminator and raise ValueError (not struct.error!)
                with self.assertRaises(ValueError, msg=mod.__name__):
                    mod._eh_frame_record(data, 0x9999)

    def test_parse_lsda_rejects_table_overrun(self):
        # lpstart=0xff, ttype=0xff, callsite=0x01, table_len=3, but 4 bytes of uleb entries (overruns end by 1!)
        lsda = bytes([0xFF, 0xFF, 0x01, 3, 0, 1, 2, 3])
        secs = {0x5000: (0, len(lsda))}
        for mod in (m3, m4):
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod._parse_lsda(lsda, secs, 0x5000)


if __name__ == "__main__":
    unittest.main()
