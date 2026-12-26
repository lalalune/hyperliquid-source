#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("string_move_115", os.path.join(ROOT, "tools", "string_move_115.py"))
mod = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class NullSourceMove(unittest.TestCase):
    def test_default_null_source_exchanges(self):
        dst = mod.StringObj(b"dst")
        src = mod.StringObj(b"abc", null_pointer=True)
        mod.move_assign(dst, src)
        self.assertIsNone(dst.ptr)
        self.assertEqual(dst.size, 3)
        self.assertIsNone(dst.capacity)
        self.assertEqual(src.ptr, "inline")
        self.assertEqual(src.size, 0)
        self.assertEqual(src.content(), b"")
    def test_null_source_into_heap_dst(self):
        dst = mod.StringObj(b"x" * 20, heap=True)
        old_buf = dst.ptr
        src = mod.StringObj(b"abc", null_pointer=True)
        mod.move_assign(dst, src)
        self.assertIsNone(dst.ptr)
        self.assertIs(src.ptr, old_buf)
        self.assertEqual(src.size, 0)
    def test_heap_and_inline_moves_unchanged(self):
        dst = mod.StringObj(b"dst")
        src = mod.StringObj(b"y" * 20, heap=True)
        mod.move_assign(dst, src)
        self.assertEqual(dst.content(), b"y" * 20)
        self.assertEqual(src.content(), b"")
        dst2 = mod.StringObj(b"dst")
        mod.move_assign(dst2, mod.StringObj(b"hi"))
        self.assertEqual(dst2.content(), b"hi")
if __name__ == "__main__":
    unittest.main()
