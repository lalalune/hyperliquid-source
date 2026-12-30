"""dec_lookup must verify the whole 33-byte keyed-lookup shape.

Only the movdqu/pcmpeqb prefix and the lea were checked, so a body
whose tail returns the field on inequality (cmovne), compares a
shorter mask, masks into another register, or never returns was
still recorded by analyze() as the equality keyed lookup.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import subtrait_groups as subject  # noqa: E402

BODY = 0x1000
KEY = 0x2000
# The retained io-group lookup body (accessor_io_group.objdump.txt),
# with the key displacement and field offset left to the fixture.
LOOKUP = bytes.fromhex(
    'f30f6f06' '660f7405' '00000000' '660fd7c8' '488d5738'
    '31c0' '81f9ffff0000' '480f44c2' 'c3')


def image(mutate=None):
    raw = bytearray(0x2010)
    body = bytearray(LOOKUP)
    body[8:12] = (KEY - (BODY + 12)).to_bytes(4, 'little',
                                              signed=True)
    if mutate is not None:
        mutate(body)
    raw[BODY:BODY + 33] = body
    raw[KEY:KEY + 16] = bytes(range(16))
    return bytes(raw)


class DecLookupShapeTests(unittest.TestCase):
    def decode(self, mutate=None):
        with mock.patch.object(
                subject, 'read',
                lambda data, va, size: bytes(data[va:va + size])):
            return subject.dec_lookup(image(mutate), BODY)

    def test_exact_lookup_body_is_accepted(self):
        self.assertEqual(
            self.decode(),
            (KEY, '000102030405060708090a0b0c0d0e0f', 0x38))

    def test_inequality_tail_is_refused(self):
        # cmove -> cmovne: returns self+0x38 when the key differs.
        with self.assertRaisesRegex(ValueError, 'lookup shape'):
            self.decode(lambda body: body.__setitem__(30, 0x45))

    def test_shorter_mask_compare_is_refused(self):
        # cmp ecx,0xffff -> cmp ecx,0xfffe.
        with self.assertRaisesRegex(ValueError, 'lookup shape'):
            self.decode(lambda body: body.__setitem__(24, 0xFE))

    def test_mask_into_another_register_is_refused(self):
        # pmovmskb ecx,xmm0 -> pmovmskb edx,xmm0.
        with self.assertRaisesRegex(ValueError, 'lookup shape'):
            self.decode(lambda body: body.__setitem__(15, 0xD0))

    def test_missing_return_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'lookup shape'):
            self.decode(lambda body: body.__setitem__(32, 0x90))


if __name__ == '__main__':
    unittest.main()
