"""census() must count a call/lea ending exactly at the end of .text."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import catchup_initial_state_115 as packet

BASE = 0x100000


def elf_with_text(code):
    """Minimal ELF64-LE with one .text section at BASE holding code."""
    names = b'\0.text\0.shstrtab\0'
    text_off = 64
    names_off = text_off + len(code)
    shoff = names_off + len(names)
    header = bytearray(64)
    header[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', header, 40, shoff)
    struct.pack_into('<HHH', header, 58, 64, 3, 2)
    def sh(name, typ, flags, addr, off, size):
        return struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size,
                           0, 0, 1, 0)
    return bytes(header) + code + names + b''.join([
        sh(0, 0, 0, 0, 0, 0),
        sh(1, 1, 0x6, BASE, text_off, len(code)),
        sh(7, 3, 0, 0, names_off, len(names)),
    ])


class CensusTailTests(unittest.TestCase):
    def test_call_ending_at_text_end_is_counted(self):
        # nop padding, then a 5-byte direct call to the shim as the
        # final bytes of .text (start len-5, previously unscanned).
        at = BASE + 3
        disp = packet.SHIM - (at + 5)
        code = b'\x90\x90\x90\xe8' + struct.pack('<i', disp)
        calls, _ = packet.census(elf_with_text(code))
        self.assertEqual(calls[hex(packet.SHIM)], [hex(at)])

    def test_lea_ending_at_text_end_is_counted(self):
        # A 7-byte lea of the vtable as the final bytes of .text
        # (start len-7, previously unscanned).
        at = BASE + 2
        disp = packet.VTABLE - (at + 7)
        code = b'\x90\x90\x48\x8d\x3d' + struct.pack('<i', disp)
        _, leas = packet.census(elf_with_text(code))
        self.assertEqual(leas[hex(packet.VTABLE)], [hex(at)])

    def test_truncated_tail_forms_are_not_counted(self):
        calls, leas = packet.census(elf_with_text(b'\x90\xe8\x01\x02'))
        self.assertTrue(all(not v for v in calls.values()))
        self.assertTrue(all(not v for v in leas.values()))


if __name__ == '__main__':
    unittest.main()
