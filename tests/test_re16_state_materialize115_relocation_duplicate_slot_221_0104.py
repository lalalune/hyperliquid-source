import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re16_state_materialize115 as tool  # noqa: E402

R_RELATIVE = 8
R_GLOB_DAT = 6
R_NONE = 0

SHSTRTAB = b"\x00.rela.dyn\x00.text\x00.shstrtab\x00"
NAME_RELA_DYN = 1
NAME_TEXT = 11
NAME_SHSTRTAB = 17


def _elf(rela_entries):
    """Minimal ELF64-LE image carrying one .rela.dyn table.

    Sections: null, .rela.dyn (the given 24-byte entries), .text,
    .shstrtab. Enough for elf_index.sections and for Image(check=False),
    which skips the pinned-binary digest.
    """
    rela = b"".join(struct.pack("<QQq", where, info, addend)
                    for where, info, addend in rela_entries)
    text = b"\x90" * 16
    header_size = 64
    rela_off = header_size
    text_off = rela_off + len(rela)
    shstr_off = text_off + len(text)
    shoff = shstr_off + len(SHSTRTAB)
    count = 4

    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2  # ELFCLASS64
    ident[5] = 1  # ELFDATA2LSB
    ident[6] = 1  # EV_CURRENT
    header = bytes(ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        3,          # e_type = ET_DYN
        62,         # e_machine = EM_X86_64
        1,          # e_version
        0,          # e_entry
        0,          # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        header_size,
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        count,      # e_shnum
        3,          # e_shstrndx
    )

    def shdr(name, typ, flags, addr, off, size, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off,
                           size, 0, 0, 8, entsize)

    sections = b"".join([
        bytes(64),
        shdr(NAME_RELA_DYN, 4, 2, 0x1000, rela_off, len(rela), 24),
        shdr(NAME_TEXT, 1, 6, 0x2000, text_off, len(text)),
        shdr(NAME_SHSTRTAB, 3, 0, 0, shstr_off, len(SHSTRTAB)),
    ])
    return header + rela + text + SHSTRTAB + sections


def _relative(where, addend):
    return (where, R_RELATIVE, addend)


def _glob_dat(where, sym):
    return (where, (sym << 32) | R_GLOB_DAT, 0)


class DuplicateRelocationSlotTests(unittest.TestCase):
    def test_duplicate_relative_slot_is_rejected(self):
        data = _elf([_relative(0x3000, 0x1111), _relative(0x3000, 0x2222)])
        with self.assertRaises(ValueError) as caught:
            tool.Image(data, check=False)
        self.assertIn("duplicate relocation slot", str(caught.exception))

    def test_duplicate_glob_dat_slot_is_rejected(self):
        data = _elf([_glob_dat(0x3000, 3), _glob_dat(0x3000, 4)])
        with self.assertRaises(ValueError) as caught:
            tool.Image(data, check=False)
        self.assertIn("duplicate relocation slot", str(caught.exception))

    def test_relative_then_glob_dat_same_slot_is_rejected(self):
        # The GLOB_DAT would overwrite relative[slot] while imports[slot]
        # names the other binding, so the slot resolves to a target no
        # single entry describes.
        data = _elf([_relative(0x3000, 0x1111), _glob_dat(0x3000, 3)])
        with self.assertRaises(ValueError) as caught:
            tool.Image(data, check=False)
        self.assertIn("duplicate relocation slot", str(caught.exception))

    def test_glob_dat_then_relative_same_slot_is_rejected(self):
        # The RELATIVE would overwrite relative[slot] while imports[slot]
        # still names the GLOB_DAT symbol.
        data = _elf([_glob_dat(0x3000, 3), _relative(0x3000, 0x1111)])
        with self.assertRaises(ValueError) as caught:
            tool.Image(data, check=False)
        self.assertIn("duplicate relocation slot", str(caught.exception))

    def test_well_formed_table_parses_as_before(self):
        data = _elf([
            _relative(0x3000, 0x1111),
            _glob_dat(0x3008, 3),
            (0x3010, R_NONE, 0),
            (0x3010, R_NONE, 0),  # uncredited entries are never assigned
        ])
        image = tool.Image(data, check=False)
        self.assertEqual(image.relative[0x3000], 0x1111)
        self.assertEqual(image.relative[0x3008], tool.IMPORT_BASE + 16 * 3)
        self.assertEqual(image.imports, {0x3008: 3})
        self.assertNotIn(0x3010, image.relative)


if __name__ == "__main__":
    unittest.main()
