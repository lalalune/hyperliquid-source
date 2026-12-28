import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import object_destructor_5b3a0_115 as mod
class Run685(unittest.TestCase):
    def test_aliased_and_cross_inline_refuse(self):
        with self.assertRaises(ValueError):
            mod.destruct(mod.Holder(buf_begin=0x5000, buf_count=4,
                                    sub_buf_begin=0x5000, sub_buf_count=4))
        with self.assertRaises(ValueError):
            mod.destruct(mod.Holder(buf_begin=0x1088, buf_count=2,
                                    sub_buf_begin=0x1088, sub_buf_count=2))
        with self.assertRaises(ValueError):
            mod.destruct(mod.Holder(buf_begin=0x1108, buf_count=2,
                                    sub_buf_begin=0x1108, sub_buf_count=2))
    def test_well_formed_control(self):
        trace = mod.destruct(mod.Holder(buf_begin=0x5000, buf_count=4,
                                        sub_buf_begin=0x6000,
                                        sub_buf_count=2))
        self.assertIn(("free_buffer", mod.PLT_DELETE, 0x5000, 32), trace)
        self.assertIn(("free_buffer_tail", mod.PLT_DELETE, 0x6000, 16),
                      trace)
        trace = mod.destruct(mod.Holder(buf_begin=0x1108, buf_count=2,
                                        sub_buf_begin=0x1088,
                                        sub_buf_count=2))
        self.assertFalse(any(t[0].startswith("free_buffer") for t in trace))
if __name__ == "__main__":
    unittest.main()
