import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_bintableinit_caller_1walk_extract_sizeclass_1site  # noqa: E402
import node115_lu_bintableinit_caller_1walk_extract_1site  # noqa: E402
import node115_lu_bintableinit_caller_1walk_extract_trylock_1site  # noqa: E402
import node115_lu_bintableinit_caller_2scan_fieldset_1site  # noqa: E402
import node115_lu_bintableinit_caller_2walk_constwrite_1site  # noqa: E402
import node115_lu_bintableinit_caller_2walk_fieldwrite_1site  # noqa: E402
import node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site  # noqa: E402
import node115_lu_bintableinit_caller_4bsr_sizeclass_1site  # noqa: E402
import node115_lu_bintableinit_caller_4walk_resolveall_1site  # noqa: E402
import node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site  # noqa: E402

MODS = (node115_bintableinit_caller_1walk_extract_sizeclass_1site, node115_lu_bintableinit_caller_1walk_extract_1site, node115_lu_bintableinit_caller_1walk_extract_trylock_1site, node115_lu_bintableinit_caller_2scan_fieldset_1site, node115_lu_bintableinit_caller_2walk_constwrite_1site, node115_lu_bintableinit_caller_2walk_fieldwrite_1site, node115_lu_bintableinit_caller_2walk_fieldwrite_ecxgate_1site, node115_lu_bintableinit_caller_4bsr_sizeclass_1site, node115_lu_bintableinit_caller_4walk_resolveall_1site, node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site,)


def _build_elf_with_eh_frame(eh_bytes, eh_va=0x2000):
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 0x100
    shstr_off = eh_off + len(eh_bytes)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    pad = b"\x00" * (shoff - (shstr_off + len(shstr)))
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, 3, 2)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 2, eh_va, eh_off, len(eh_bytes), 0, 0, 8, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 11, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(ehdr).ljust(eh_off, b"\x00") + eh_bytes + shstr + pad + sh0 + sh1 + sh2


def _make_eh_with_personality(p_enc, p_payload, eh_va=0x2000, fde_target=0x4000, fde_rng=0x20):
    aug_data = bytes([p_enc]) + p_payload + bytes([0x1B])
    cie_body = (
        struct.pack("<I", 0)
        + bytes([1])
        + b"zPR\x00"
        + bytes([1, 0x78, 16, len(aug_data)])
        + aug_data
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_off = len(cie)
    cie_id = fde_off + 4
    field_va = eh_va + fde_off + 8
    fde_body = struct.pack("<IiI", cie_id, fde_target - field_va, fde_rng) + bytes([0])
    fde = struct.pack("<I", len(fde_body)) + fde_body
    return cie + fde + struct.pack("<I", 0)


class TestDwEhPeEncSize(unittest.TestCase):
    def test_fixed_widths_and_uleb_sleb_personality(self):
        cases = [
            (0x00, b"\x11" * 8),          # absptr (8B)
            (0x02, b"\x22" * 2),          # udata2 (2B)
            (0x03, b"\x33" * 4),          # udata4 (4B)
            (0x04, b"\x44" * 8),          # udata8 (8B)
            (0x0A, b"\x55" * 2),          # sdata2 (2B)
            (0x0B, b"\x66" * 4),          # sdata4 (4B)
            (0x0C, b"\x77" * 8),          # sdata8 (8B)
            (0x01, b"\x80\x80\x01"),     # uleb128 (3B)
            (0x09, b"\x80\x80\x7f"),     # sleb128 (3B)
        ]
        for mod in MODS:
            for enc, payload in cases:
                elf = _build_elf_with_eh_frame(_make_eh_with_personality(enc, payload))
                fdes = mod.parse_eh_frame(elf)
                self.assertEqual(fdes, [(0x4000, 0x4020)], (mod.__name__, hex(enc)))

    def test_reserved_encoding_nibbles_rejected(self):
        for mod in MODS:
            for bad_enc in (0x05, 0x06, 0x07, 0x08, 0x0D, 0x0E, 0x0F):
                elf = _build_elf_with_eh_frame(_make_eh_with_personality(bad_enc, b"\x00" * 8))
                with self.assertRaises(ValueError, msg=(mod.__name__, hex(bad_enc))):
                    mod.parse_eh_frame(elf)


if __name__ == "__main__":
    unittest.main()
