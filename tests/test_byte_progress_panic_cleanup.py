"""The thread-local panic-count cleanup in tools/byte_progress.py, on the forms that node #115 contains."""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

DEC, CLEAR = bytes.fromhex('6448ff0c25'), bytes.fromhex('64c60425')
# one function of node #115 for every way the caught payload is saved between the two instructions
NODE = {0x14795f0: '4989d7', 0x1475d50: '4989d4', 0x2953550: '4889d1', 0x5ce91b0: '4989d6',
        0x2a10840: '4989c74989d6', 0x2a105f0: '4989c64989d7', 0x2a164e0: '4989c74889542418',
        0x2a10bb0: '48894424204889542418', 0x5663700: '48894424284889542420', 0x5660fb0: '4989c74889542408',
        0x5661470: '4989c74889542410', 0x2a14830: '48894424104889542418', 0x2a16bd0: '48894424204989d7'}


class Image:
    def __init__(self):
        self.blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        at, = struct.unpack_from('<Q', self.blob, 32)
        count, = struct.unpack_from('<H', self.blob, 56)
        self.segments = [s for s in (struct.unpack_from('<IIQQQQQQ', self.blob, at + 56 * i) for i in range(count)) if s[0] == 1]

    def read(self, va, size):
        offset, base = next((s[2], s[3]) for s in self.segments if s[3] <= va < s[3] + s[5])
        return self.blob[offset + va - base:offset + va - base + size]


def cleanup(save, base):
    """(object bytes, linked bytes, relocation rows) of a cleanup that saves the payload with these instructions"""
    tail = 9 + len(save) + 4
    source = b'\x90' + DEC + bytes(4) + save + CLEAR + bytes(5) + b'\xc3'
    linked = b'\x90' + DEC + struct.pack('<i', base) + save + CLEAR + struct.pack('<i', base + 8) + b'\0\xc3'
    return source, linked, [dict(offset=6, kind=23, addend=0, tls_offset=base), dict(offset=1 + tail, kind=23, addend=8, tls_offset=base)]


class PanicCleanup(unittest.TestCase):
    def test_forms_of_the_node(self):
        image = Image()
        for va, save in NODE.items():
            save = bytes.fromhex(save)
            body = image.read(va, 6000)
            at = next(i for i in range(len(body)) if body.startswith(DEC, i) and body.startswith(save + CLEAR, i + 9))
            base, = struct.unpack_from('<i', body, at + 5)
            source, linked, rows = cleanup(save, base)
            self.assertEqual(linked[1:-1], body[at:at + len(linked) - 2], hex(va))
            self.assertTrue(compare(source, linked, rows)['relocation_qualified'], hex(va))
            for i in range(1, len(linked) - 1):  # any other byte in the linked code is refused
                bad = bytearray(linked)
                bad[i] ^= 1
                with self.assertRaisesRegex(ValueError, 'TPOFF32'):
                    compare(source, bytes(bad), rows)

    def test_other_instructions_are_refused(self):
        for name, save in (('rcx is no payload register', '4889cb'), ('rcx to the stack', '48894c2408'), ('a load', '488b542418'),
                           ('three moves', '4989c74989d64989d5'), ('32-bit move', '89d1'), ('nop', '90')):
            source, linked, rows = cleanup(bytes.fromhex(save), -1120)
            with self.subTest(name), self.assertRaisesRegex(ValueError, 'Unexpected TPOFF32 instruction'):
                compare(source, linked, rows)

    def test_the_two_fields_belong_together(self):
        source, linked, rows = cleanup(b'', -1120)
        rows[1]['tls_offset'] = -1112
        with self.assertRaises(ValueError):
            compare(source, linked, rows)


if __name__ == '__main__':
    unittest.main()
