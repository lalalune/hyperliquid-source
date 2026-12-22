"""Exact-shape controls for require() in tools/unwind_compare_115.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import unwind_compare_115 as subject  # noqa: E402


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(ValueError, 'exact bool'):
                    subject.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, 'exact str'):
                    subject.require(True, message)
        subject.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            subject.require(False, 'checked fact')



class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = subject.Image.__new__(subject.Image)
        img.data = (4).to_bytes(4, "little") + bytes(0xfc)
        img.secs = {".text": {"address": 0x1000, "offset": 0, "size": 0x100},
                    ".eh_frame": {"address": 0x2000, "offset": 0, "size": 0x100},
                    ".symtab": {"address": 0, "offset": 0, "size": 0},
                    ".strtab": {"address": 0, "offset": 0, "size": 0}}
        img.cies, img.fdes, img.slots, img._frames = {}, {}, {}, {}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().body(0x1000, 4), (4).to_bytes(4, "little"))
        self.assertEqual(self._image()._offset(".text", 0x1000), 0)
        self.assertEqual(len(self._image()._record_bytes(0x2000)), 8)
        self.assertEqual(list(self._image()._symtab(".symtab", ".strtab")), [])
        cached = self._image(); cached._frames = {0x1000: {"ok": True}}
        self.assertEqual(cached.frame(0x1000), {"ok": True})
        for field, call in (("data", lambda i: i.body(0x1000, 4)),
                            ("secs", lambda i: i.body(0x1000, 4)),
                            ("secs", lambda i: i._offset(".text", 0x1000)),
                            ("data", lambda i: i._record_bytes(0x2000)),
                            ("secs", lambda i: i._record_bytes(0x2000)),
                            ("data", lambda i: list(i._symtab(".symtab", ".strtab"))),
                            ("secs", lambda i: list(i._symtab(".symtab", ".strtab"))),
                            ("_frames", lambda i: i.frame(0x1000)),
                            ("fdes", lambda i: i.frame(0x1000)),
                            ("cies", lambda i: i.frame(0x1000)),
                            ("slots", lambda i: i.frame(0x1000)),
                            ("data", lambda i: i.frame(0x1000)),
                            ("secs", lambda i: i.frame(0x1000))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == '__main__':
    unittest.main()
