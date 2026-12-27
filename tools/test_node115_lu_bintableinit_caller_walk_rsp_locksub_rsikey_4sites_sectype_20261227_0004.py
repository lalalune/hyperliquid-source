import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites as m


def _elf(types=None):
    types = types or {}
    shstr = b"\x00.text\x00.eh_frame\x00.rela.dyn\x00.shstrtab\x00"

    def off(n):
        return shstr.index(n.encode())

    data = bytearray(0x2000)
    data[0x1A00:0x1A00 + len(shstr)] = shstr
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1,
                            0, 0, 0x1B00, 0, 64, 0, 0, 64, 5, 4)
    secs = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (off(".text"), types.get(".text", 1), 6, 0x2000,
             0x1000, 0x100, 0, 0, 16, 0),
            (off(".eh_frame"), types.get(".eh_frame", 1), 2,
             0x401800, 0x1800, 0x10, 0, 0, 8, 0),
            (off(".rela.dyn"), types.get(".rela.dyn", 4), 2,
             0x401900, 0x1900, 24, 0, 0, 8, 24),
            (off(".shstrtab"), 3, 0, 0, 0x1A00, len(shstr),
             0, 0, 1, 0)]
    for i, sec in enumerate(secs):
        data[0x1B00 + i * 64:0x1B00 + (i + 1) * 64] = \
            struct.pack("<IIQQQQIIQQ", *sec)
    return bytes(data)


def _secs(data):
    out = m._elf_sections(data)
    return out[1] if isinstance(out, tuple) else out


class SectionType(unittest.TestCase):
    def test_complete(self):
        secs = _secs(_elf())
        self.assertIn(".text", secs)
        self.assertIn(".rela.dyn", secs)

    def test_nobits_text_refused(self):
        # SHT_NOBITS occupies no file bytes.
        with self.assertRaisesRegex(ValueError, "type is not"):
            _secs(_elf({".text": 8}))

    def test_note_eh_frame_refused(self):
        with self.assertRaisesRegex(ValueError, "type is not"):
            _secs(_elf({".eh_frame": 7}))

    def test_progbits_rela_refused(self):
        # .rela.dyn must be SHT_RELA, not SHT_PROGBITS.
        with self.assertRaisesRegex(ValueError, "type is not"):
            _secs(_elf({".rela.dyn": 1}))
