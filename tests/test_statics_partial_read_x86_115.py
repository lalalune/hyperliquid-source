import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


class StaticsPartialReadTests(unittest.TestCase):
    def setUp(self):
        self.machine = x86_115.Machine(None)
        self.machine.memory.statics[0x1000] = 0x1122334455667788

    def test_full_slot_read_unchanged(self):
        self.assertEqual(self.machine.memory.read(0x1000, 8), 0x1122334455667788)
        self.assertEqual(self.machine.memory.read(0x1000, 16), 0x1122334455667788)

    def test_narrow_read_at_slot_base(self):
        # A byte/dword read of a static slot is the low part of the
        # stored pointer, not an OverflowError from to_bytes.
        self.assertEqual(self.machine.memory.read(0x1000, 1), 0x88)
        self.assertEqual(self.machine.memory.read(0x1000, 4), 0x55667788)

    def test_read_inside_slot(self):
        self.assertEqual(self.machine.memory.read(0x1004, 4), 0x11223344)
        self.assertEqual(self.machine.memory.read(0x1001, 2), 0x6677)
        self.assertEqual(self.machine.memory.bytes_at(0x1007, 1), b"\x11")


if __name__ == "__main__":
    unittest.main()
