import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_insert_18rsp_2sites as m1  # noqa: E402
import node115_lu_bintableinit_caller_strinsert_18rsp_2sites as m2  # noqa: E402
import node115_lu_bintableinit_caller_walk_18rsp_2sites as m3  # noqa: E402
import node115_lu_bintableinit_caller_walk_rsp_3exit_2sites as m4  # noqa: E402


def _build_eh_with_bg():
    # CIE with aug="zBGR", aug_data_len=1, aug_data=[0x1b (pcrel sdata4)]
    cie_body = (
        struct.pack("<I", 0)         # CIE id = 0
        + b"\x01"                    # version = 1
        + b"zBGR\x00"                # augmentation: B and G are 0-byte flags, R is 1 byte
        + b"\x01"                    # code_align = 1
        + b"\x78"                    # data_align = -8 (sleb128)
        + b"\x10"                    # ret_reg = 16
        + b"\x01\x1b"                # aug_len = 1, FDE enc = 0x1b (pcrel sdata4)
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    # FDE pointing back to CIE at offset 0 (cie_ptr = len(cie) + 4)
    fde_off = len(cie)
    cie_ptr = fde_off + 4
    # init_loc field is at VA 0x2000 + fde_off + 8; disp = 0x1000 -> start = 0x3000 + fde_off + 8
    fde_body = struct.pack("<Iii", cie_ptr, 0x1000, 0x40) + b"\x00"
    fde = struct.pack("<I", len(fde_body)) + fde_body
    eh = cie + fde + struct.pack("<I", 0)
    return eh, 0x2000 + fde_off + 8 + 0x1000


class TestCieAugBgFlags(unittest.TestCase):
    def test_bg_augmentation_flags_consume_zero_bytes(self):
        eh, want_start = _build_eh_with_bg()
        secs = {".eh_frame": (0x2000, 0, len(eh))}
        for mod in (m1, m2, m3, m4):
            if mod is m3:
                cies, fdes = mod.parse_eh_frame(eh, 0x2000)
                self.assertEqual(cies[0], 0x1B, mod.__name__)
                self.assertEqual(fdes, [(want_start, 0x40)], mod.__name__)
            elif mod is m4:
                fdes = mod.parse_fdes(eh, secs)
                self.assertEqual(len(fdes), 1, mod.__name__)
                self.assertEqual(fdes[0][0], want_start, mod.__name__)
            else:
                cies, fdes = mod.parse_eh_frame(eh, secs)
                self.assertEqual(cies[0], 0x1B, mod.__name__)
                self.assertEqual(fdes, [(want_start, 0x40)], mod.__name__)


if __name__ == "__main__":
    unittest.main()
