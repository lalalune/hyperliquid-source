import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import two_flag_callback_exits_115 as mod

class Run682(unittest.TestCase):
    def _mem(self):
        mem = mod.Mem(0, 0x4000)
        this = 0x1000
        mem.setq(this + 0x10, 100)
        mem.setq(this + 0x20, 0x2000)
        mem.setq(0x2000, 0x3000)
        mem.setq(0x3010, 0x9999)
        return mem, this
    def test_non_callable_refuses_before_lock(self):
        mem, this = self._mem()
        log = []
        with self.assertRaises(ValueError):
            mod.free_mem_with_cache(mem, log, this, 10, chain_call=123)
        self.assertEqual(log, [])
        self.assertEqual(mem.q(this + 0x10), 100)
    def test_baseexception_unwind_unlocks(self):
        mem, this = self._mem()
        log = []
        self.assertEqual(
            mod.free_mem_with_cache(mem, log, this, 10), 90)
        mem, this = self._mem()
        log = []
        def boom(fn, out, obj, total):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            mod.free_mem_with_cache(mem, log, this, 10, chain_call=boom)
        self.assertIn(("unlock", this + 0x30), log)
if __name__ == "__main__":
    unittest.main()
