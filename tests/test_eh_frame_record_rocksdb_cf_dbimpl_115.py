import pathlib
import struct
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import check_cf_paths_supported115 as m_cf  # noqa: E402
import check_concurrent_writes_supported115 as m_cw  # noqa: E402
import dbimpl_validate_options_1arg115 as m_db  # noqa: E402


class TestRocksdbReadelfEhFrame115(unittest.TestCase):
    def test_eh_frame_record_low_idx_va_and_4byte_terminator(self):
        # Section at file off=0x100, VA=0x5000 (VA != off), single-digit "[ 9]"
        cie = struct.pack("<III", 8, 0, 0)
        # FDE at i=12: field_va = 0x5000 + 12 + 8 = 0x5014; target = 0x6014 -> disp = 0x1000
        # aug_len=4, lsda_disp=0x200 -> lsda_va = 0x5014 + 9 + 0x200 = 0x521d
        fde_body = struct.pack("<IiIBi", 16, 0x1000, 0x80, 4, 0x200)
        fde = struct.pack("<I", len(fde_body)) + fde_body
        eh = cie + fde + struct.pack("<I", 0)
        data = b"\x00" * 0x100 + eh
        fake_readelf = f"  [ 9] .eh_frame PROGBITS 0000000000005000 000100 {len(eh):06x} 00 A 0 0 8\n".encode()

        for mod in (m_cf, m_cw):
            with mock.patch.object(mod, "_bin_path", return_value="fake"), mock.patch.object(
                mod.subprocess, "check_output", return_value=fake_readelf
            ):
                rec = mod._eh_frame_record(data, 0x6014)
                self.assertEqual(rec, (12, len(fde_body), 0x80, 4, 0x521D), mod.__name__)
                # Miss path must cleanly hit the 4-byte zero terminator instead of struct.error
                with self.assertRaises(ValueError):
                    mod._eh_frame_record(data, 0x9999)

    def test_dbimpl_no_lsda_low_idx_and_section_va(self):
        # Place FDE at FDE_EH_FRAME_OFF inside a synthetic .eh_frame with VA != file off
        eh_off = 0x40
        eh_va = 0x200000
        fde_off = 0x20
        field_va = eh_va + fde_off + 8
        disp = m_db.START - field_va
        rec = struct.pack("<IIiIBB", 0x20, 0x10, disp, 0x303, 0, 0x45) + b"\x00" * 18
        eh_size = fde_off + 36
        data = b"\x00" * (eh_off + fde_off) + rec
        fake_readelf = f"  [ 9] .eh_frame PROGBITS {eh_va:016x} {eh_off:06x} {eh_size:06x} 00 A 0 0 8\n".encode()

        with mock.patch.object(m_db, "FDE_EH_FRAME_OFF", fde_off), mock.patch.object(
            m_db, "_bin_path", return_value="fake"
        ), mock.patch.object(m_db.subprocess, "check_output", return_value=fake_readelf):
            legs = m_db._no_lsda(data)
            self.assertTrue(all(ok for _name, ok, _detail in legs), legs)


if __name__ == "__main__":
    unittest.main()
