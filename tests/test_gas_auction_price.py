"""Exact-type controls for the node #115 gas auction price helpers."""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import gas_auction_price as packet


class ExactTypeControls(unittest.TestCase):
    def test_valid_spellings_unchanged(self):
        self.assertEqual(packet.to_float(0x3FF0000000000000), 1.0)
        # Wide exact integers still wrap at qword width.
        self.assertEqual(
            packet.to_float((1 << 64) + 0x3FF0000000000000), 1.0)
        self.assertEqual(packet.to_bits(1.0), 0x3FF0000000000000)
        self.assertEqual(packet.to_bits(-0.0), 0x8000000000000000)
        self.assertEqual(packet.fdiv(1.0, 4.0), 0.25)
        self.assertTrue(math.isinf(packet.fdiv(1.0, 0.0)))
        self.assertTrue(math.isnan(packet.fdiv(0.0, 0.0)))

    def test_non_exact_spellings_refused(self):
        class SneakyBits(int):
            def __and__(self, other):
                return 0x3FF0000000000000 & other

        class FloatSubclass(float):
            pass

        # bool aliased 1, SneakyBits(0) spelled the bits of 1.0,
        # and int/bool operands were silently widened to doubles.
        for fn, args in ((packet.to_float, (True,)),
                         (packet.to_float, (SneakyBits(0),)),
                         (packet.to_float, (1.0,)),
                         (packet.to_bits, (1,)),
                         (packet.to_bits, (True,)),
                         (packet.to_bits, (FloatSubclass(1.0),)),
                         (packet.fdiv, (1, 2)),
                         (packet.fdiv, (True, 1.0)),
                         (packet.fdiv, (FloatSubclass(1.0), 2.0))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class ImageOffsetGuard(unittest.TestCase):
    def test_offset_requires_exact_int_va(self):
        img = object.__new__(packet.Image)
        img.blob = bytes(32)
        img.mapped = [{"address": 0x1000, "offset": 0, "size": 16, "type": 1}]
        self.assertEqual(img.offset(0x1000), 0)
        self.assertEqual(img.offset(0x100F), 15)
        for va in (float(0x1000), True, "4096"):
            with self.assertRaises(ValueError):
                img.offset(va)



class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = packet.Image.__new__(packet.Image)
        img.blob = b"12345678"
        img.mapped = [{"address": 0x1000, "size": 8, "offset": 0}]
        img.named = {".text": {"address": 0x1000, "offset": 0, "size": 8},
                     ".rela.dyn": {"offset": 0, "size": 0}}
        img.starts = [0x1000]
        img.fde_ends = {0x1000: 0x1008}
        img.relative_map = {}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().offset(0x1000), 0)
        self.assertEqual(self._image().fde(0x1000), (0x1000, 0x1008))
        self.assertEqual(self._image().exact_fde(0x1000), (0x1000, 0x1008))
        self.assertEqual(self._image().text_bytes(), (0x1000, b"12345678"))
        self.assertEqual(list(self._image().relocations()), [])
        self.assertEqual(self._image().relative(), {})
        for field, call in (("mapped", lambda i: i.offset(0x1000)),
                            ("starts", lambda i: i.fde(0x1000)),
                            ("fde_ends", lambda i: i.fde(0x1000)),
                            ("named", lambda i: i.text_bytes()),
                            ("blob", lambda i: i.text_bytes()),
                            ("named", lambda i: list(i.relocations())),
                            ("relative_map", lambda i: i.relative())):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == '__main__':
    unittest.main()
