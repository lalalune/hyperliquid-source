import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_variant_dispatch_crosswalk_115 as m


def _build_elf_for_image():
    shstr = b"\x00.text\x00.shstrtab\x00.comment\x00.rela.dyn\x00.eh_frame_hdr\x00.eh_frame\x00"
    text_off, shstr_off, comment_off, rela_off, hdr_off, eh_off, shoff = 0x100, 0x120, 0x180, 0x1A0, 0x1C0, 0x1E0, 0x200
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 7, 2)
    # .eh_frame_hdr: ver=1, eh_frame_ptr_enc=0x1b (pcrel sdata4), fde_count_enc=0x03 (udata4), table_enc=0x3b
    # eh_frame_ptr field is at va 0x3004 -> points to .eh_frame at va 0x3020 (delta = 0x1c), fde_count = 0
    hdr_bytes = struct.pack("<BBBBiI", 1, 0x1B, 0x03, 0x3B, 0x3020 - 0x3004, 0)
    eh_bytes = struct.pack("<I", 0)
    sh0 = b"\x00" * 64
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x1000, text_off, 16, 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0x0, shstr_off, len(shstr), 0, 0, 1, 0)
    sh3 = struct.pack("<IIQQQQIIQQ", 17, 1, 0, 0x1000, comment_off, 16, 0, 0, 1, 0)
    sh4 = struct.pack("<IIQQQQIIQQ", 26, 4, 2, 0x2000, rela_off, 0, 0, 0, 8, 24)
    sh5 = struct.pack("<IIQQQQIIQQ", 36, 1, 2, 0x3000, hdr_off, len(hdr_bytes), 0, 0, 4, 0)
    sh6 = struct.pack("<IIQQQQIIQQ", 50, 1, 2, 0x3020, eh_off, len(eh_bytes), 0, 0, 4, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[text_off:text_off + 16] = b"\x90" * 16
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    buf[comment_off:comment_off + 16] = b"NONALLOC_COMMENT"
    buf[hdr_off:hdr_off + len(hdr_bytes)] = hdr_bytes
    buf[eh_off:eh_off + len(eh_bytes)] = eh_bytes
    return bytes(buf) + sh0 + sh1 + sh2 + sh3 + sh4 + sh5 + sh6


class TestImageShfAllocFilter(unittest.TestCase):
    def test_image_excludes_non_alloc_sections_with_nonzero_sh_addr(self):
        elf = _build_elf_for_image()
        img = m.Image(elf)
        sec_list = getattr(img, "secs", None)
        if sec_list is None:
            sec_list = getattr(img, "file_sections", None)
        if sec_list is None:
            sec_list = getattr(img, "mapped", None)
        self.assertIsNotNone(sec_list)
        names = [s["name"] for s in sec_list]
        self.assertIn(".text", names)
        self.assertNotIn(".comment", names)


if __name__ == "__main__":
    unittest.main()
