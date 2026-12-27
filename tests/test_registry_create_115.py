#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("registry_create_115", os.path.join(ROOT, "tools", "registry_create_115.py"))
mod = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class NativeWidthAndMapFields(unittest.TestCase):
    def test_flag_byte_256_is_zero(self):
        p = mod.PatternEntry("Foo", flag=256, sub_patterns=[(0, "bar")])
        self.assertFalse(p.matches("Foo"))
        p1 = mod.PatternEntry("Foo", flag=257, sub_patterns=[(0, "bar")])
        self.assertTrue(p1.matches("Foo"))
    def test_mode_wraps_to_u32(self):
        p = mod.PatternEntry("Foo", sub_patterns=[(2**32 + 2, "bar")])
        self.assertTrue(p.matches("Foobar"))
        self.assertFalse(p.matches("FoobarX"))
    def test_next_resize_and_single_bucket(self):
        m = mod.RegistryMap()
        self.assertIsNone(m.single_bucket)
        for i in range(4):
            m.insert("k%d" % i, [i])
        self.assertEqual(m.bucket_count, 5)
        self.assertEqual(m.next_resize, 5)
    def test_normal_pattern_still_matches(self):
        self.assertTrue(mod.PatternEntry("BasicStatistics").matches("BasicStatistics"))
        self.assertFalse(mod.PatternEntry("BasicStatistics").matches("BasicStatisticsX"))
if __name__ == "__main__":
    unittest.main()
