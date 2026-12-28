import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "spinlock_aggregate_total_115.py")
    spec = importlib.util.spec_from_file_location("spinlock_aggregate_total_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SarShiftTest(unittest.TestCase):
    def test_shift_count_masked_mod_64(self):
        m = _load()
        self.assertEqual(m.sar_diff(0x800, 0, 64), 0x800)
        self.assertEqual(m.sar_diff(-8, 0, 65), -4)
        self.assertEqual(m.sar_diff(0x800, 0, 128 + 3), 0x100)

    def test_small_shift_control(self):
        m = _load()
        self.assertEqual(m.sar_diff(0x800, 0), 0x100)
        self.assertEqual(m.sar_diff(0, 8), -1)


if __name__ == "__main__":
    unittest.main()
