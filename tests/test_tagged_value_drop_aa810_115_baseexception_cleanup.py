import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import tagged_value_drop_aa810_115 as mod
class Run682(unittest.TestCase):
    def test_keyboard_interrupt_still_cleans_up(self):
        seen = []
        def emit(effect):
            seen.append(effect)
            if len(seen) == 1:
                raise KeyboardInterrupt
        value = mod.Value(0x15, a=1, b=0x1000, c=2)
        with self.assertRaises(KeyboardInterrupt):
            mod.drop(value, heap=lambda ptr: None, emit=emit)
        self.assertEqual(seen, [("twin", 0x1000), ("twin", 0x1020),
                                ("twin", 0x1040), ("twin", 0x1060),
                                ("dealloc", 0x1000, 0x40)])
    def test_well_formed_control(self):
        value = mod.Value(0x15, a=1, b=0x1000, c=1)
        self.assertEqual(mod.drop(value, heap=lambda ptr: None),
                         [("twin", 0x1000), ("twin", 0x1020),
                          ("dealloc", 0x1000, 0x40)])
if __name__ == "__main__":
    unittest.main()
