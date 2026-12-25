import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_bitmapdrain as m_bmp  # noqa: E402
import node115_lu_miss_caller_10site_threetail as m_10s  # noqa: E402
import node115_lu_miss_caller_2site_singlewalk as m_2s  # noqa: E402
import fees_credit_distribution_115 as m_fees  # noqa: E402


def _build_elf(shstr, eh_frame, eh_name_off=None, eh_hdr=None):
    off_shstr = 64
    off_eh = off_shstr + len(shstr) + 8  # gap with non-zero then NUL
    gap = b"LEAKED!\x00"
    off_hdr = off_eh + len(eh_frame)
    hdr_bytes = eh_hdr if eh_hdr is not None else b""
    trailing = b"AFTER\x00"
    shoff = off_hdr + len(hdr_bytes) + len(trailing)

    def shdr(name_off, typ, flags, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, 0, 0, 1, 0)

    if eh_name_off is None:
        eh_name_off = shstr.index(b".eh_frame")
    rows = [
        shdr(0, 0, 0, 0, 0, 0),
        shdr(1, 3, 0, 0, off_shstr, len(shstr)),
        shdr(eh_name_off, 1, 2, 0x1000, off_eh, len(eh_frame)),
    ]
    if eh_hdr is not None:
        rows.append(shdr(shstr.index(b".eh_frame_hdr"), 1, 2, 0x2000, off_hdr, len(hdr_bytes)))
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, len(rows), 1)
    return bytes(ehdr) + shstr + gap + eh_frame + hdr_bytes + trailing + b"".join(rows)


class TestEhFrameAndShstrtabBounds115(unittest.TestCase):
    def test_sections_rejects_unterminated_and_oob_shstrtab(self):
        shstr_unterm = b"\x00.shstrtab\x00.eh_frame"
        elf_unterm = _build_elf(shstr_unterm, b"\x00\x00\x00\x00", shstr_unterm.index(b".eh_frame"))
        shstr_ok = b"\x00.shstrtab\x00"
        elf_oob = _build_elf(shstr_ok, b"\x00\x00\x00\x00", len(shstr_ok))
        for mod in (m_bmp, m_10s, m_2s):
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(elf_unterm)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(elf_oob)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.parse_eh_frame(elf_unterm)
        with self.assertRaises(m_fees.EvidenceError):
            m_fees.sections(elf_unterm)
        with self.assertRaises(m_fees.EvidenceError):
            m_fees.sections(elf_oob)

    def test_cie_rejects_unterminated_augmentation_past_cie_record(self):
        # CIE length=10: cie_id=0 (4B), ver=1 (1B), aug=b"zRxxx" (5B, NO NUL inside CIE!)
        # Followed immediately by next bytes containing NUL so unbounded search leaks past CIE end.
        cie_bad = struct.pack("<IIB", 10, 0, 1) + b"zRxxx"
        next_rec = b"\x00" * 64
        eh = cie_bad + next_rec
        shstr = b"\x00.shstrtab\x00.eh_frame\x00.eh_frame_hdr\x00"
        eh_hdr = struct.pack("<BBBBII", 1, 0x1B, 0x03, 0x3B, 0, 0)
        elf = _build_elf(shstr, eh, shstr.index(b".eh_frame"), eh_hdr=eh_hdr)
        for mod in (m_bmp, m_10s, m_2s):
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.parse_eh_frame(elf)
        img = m_fees.Image(elf)
        ef = m_fees.Fdes(img)
        with self.assertRaises(m_fees.EvidenceError):
            ef.cie_r_encoding(0x1000)


if __name__ == "__main__":
    unittest.main()
