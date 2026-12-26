"""Regression tests: .text identity and rip_target length bounds.

text() took the first section merely named .text (a NOTE or a second
.text silently supplied the census bytes, and a missing .text raised
a raw StopIteration), and rip_target() unpacked a rel32 from a raw
window shorter than prefix+4, raising a raw struct.error.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import abci_step_observer_window_115 as packet  # noqa: E402


def build_elf(sections):
    """sections: list of (name, type, flags, addr, content bytes)."""
    names = b'\0'
    name_off = {}
    for name, *_ in sections:
        name_off[name] = len(names)
        names += name.encode() + b'\0'
    shstr_off = len(names)
    names += b'.shstrtab\0'
    body = bytearray(64)
    rows = [(0, 0, 0, 0, 0, 0)]
    for name, typ, flags, addr, content in sections:
        off = len(body)
        body += content
        rows.append((name_off[name], typ, flags, addr, off, len(content)))
    off = len(body)
    body += names
    rows.append((shstr_off, 3, 0, 0, off, len(names)))
    shoff = len(body)
    for name, typ, flags, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size,
                            0, 0, 1, 0)
    body[:64] = struct.pack('<16sHHIQQQIHHHHHH',
                            b'\x7fELF\x02\x01\x01' + b'\0' * 9,
                            2, 0x3e, 1, 0, 0, shoff, 0, 64, 0, 0, 64,
                            len(rows), len(rows) - 1)
    return bytes(body)


TEXT = ('.text', 1, 0x6, 0x1000, b'\xe8\x01\x00\x00\x00\xc3')


class TextIdentityTests(unittest.TestCase):
    def test_valid_text_still_reads(self):
        base, raw = packet.text(build_elf([TEXT]))
        self.assertEqual((base, raw), (0x1000, TEXT[4]))

    def test_missing_text_refused_cleanly(self):
        data = build_elf([('.rodata', 1, 0x2, 0x1000, b'1234')])
        with self.assertRaises(ValueError):
            packet.text(data)

    def test_duplicate_text_refused(self):
        data = build_elf([TEXT, ('.text', 1, 0x6, 0x2000, b'\xc3')])
        with self.assertRaises(ValueError):
            packet.text(data)

    def test_note_named_text_refused(self):
        data = build_elf([('.text', 7, 0x2, 0x1000, b'1234')])
        with self.assertRaises(ValueError):
            packet.text(data)

    def test_non_alloc_text_refused(self):
        data = build_elf([('.text', 1, 0x0, 0x1000, b'1234')])
        with self.assertRaises(ValueError):
            packet.text(data)


class RipTargetBoundsTests(unittest.TestCase):
    def test_valid_rip_target_still_reads(self):
        data = build_elf([TEXT])
        self.assertEqual(packet.rip_target(data, 0x1000, b'\xe8', 5), 0x1006)

    def test_truncated_window_refused_cleanly(self):
        data = build_elf([TEXT])
        with self.assertRaises(ValueError):
            packet.rip_target(data, 0x1000, b'\xe8', 3)


if __name__ == '__main__':
    unittest.main()
