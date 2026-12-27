import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import objectregistry_second_mutex_115 as m

class TestRezeroAndWrap(unittest.TestCase):
    def test_zero_resets_lock_count(self):
        mem = m.Memory(); reg = m.Registry(mem, 0x1000); reg.ctor()
        reg.library_mutex.lock("a"); reg.library_mutex.unlock("a")
        self.assertEqual(reg.library_mutex.lock_count, 1)
        reg.library_mutex.zero()
        self.assertEqual(reg.library_mutex.lock_count, 0)
    def test_address_wraps(self):
        mem = m.Memory()
        mem.put((1 << 64) - 8, 8, "v")
        self.assertEqual(mem.get(0, 0), "v")

if __name__ == "__main__":
    unittest.main()
