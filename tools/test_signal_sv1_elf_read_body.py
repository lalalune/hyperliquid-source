#!/usr/bin/env python3
"""Elf.read stays inside one PT_LOAD; body_of finds a wider containing FDE."""
import os, struct, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import signal_sv1_writer_static as mod

def elf_with_segment():
    # Minimal ELF64 header + one PT_LOAD (va 0x1000, off 0x100, filesz 4)
    # + one null section header so Elf.__init__ can parse names.
    data = bytearray(0x200)
    struct.pack_into('<Q', data, 0x20, 0x40)          # e_phoff
    struct.pack_into('<HH', data, 0x36, 56, 1)        # e_phentsize, e_phnum
    struct.pack_into('<IIQQQQQQ', data, 0x40, 1, 5, 0x100, 0x1000, 0x1000, 4, 4, 0x1000)
    struct.pack_into('<Q', data, 0x28, 0x80)          # e_shoff
    struct.pack_into('<HHH', data, 0x3a, 64, 1, 0)    # e_shentsize, e_shnum, e_shstrndx
    struct.pack_into('<IIQQQQIIQQ', data, 0x80, 0, 3, 0, 0, 0x1f0, 1, 0, 0, 1, 0)
    data[0x100:0x108] = b'ABCDEFGH'
    return mod.Elf(bytes(data))

class ElfReadBody(unittest.TestCase):
    def test_read_crossing_segment_end_refused(self):
        elf = elf_with_segment()
        self.assertEqual(elf.read(0x1000, 4), b'ABCD')
        with self.assertRaises(ValueError):
            elf.read(0x1002, 4)  # runs past filesz into trailing bytes
    def test_body_of_wider_containing_fde(self):
        elf = elf_with_segment()
        elf._fdes = [(0x1000, 0x1100), (0x1040, 0x1050)]
        self.assertEqual(elf.body_of(0x1080), (0x1000, 0x1100))
        self.assertEqual(elf.body_of(0x1045), (0x1040, 0x1050))
        self.assertIsNone(elf.body_of(0x1200))

if __name__ == '__main__':
    unittest.main()
