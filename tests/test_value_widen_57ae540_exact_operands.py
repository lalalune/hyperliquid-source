import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import value_widen_57ae540 as m

class _Meta(type):
    def __eq__(cls, other):
        return True
    __hash__ = type.__hash__

class Evil(metaclass=_Meta):
    """Not a list/tuple/bytes/int/float, but type(Evil) == anything, so a
    `type(v) in (...)` membership guard waves it through and its
    dunders spell the operand."""
    def __init__(self, items=()):
        self._items = list(items)
    def __len__(self):
        return len(self._items)
    def __getitem__(self, index):
        return self._items[index]
    def __iter__(self):
        return iter(self._items)
    def __bool__(self):
        return bool(self._items)
    def __bytes__(self):
        return bytes(self._items)
    def __float__(self):
        return 1.5
    def __int__(self):
        return 1


class ExactOperands(unittest.TestCase):
    def test_membership_spelling_refused(self):
        with self.assertRaises(ValueError):
            m.widen(Evil([0, 7] + [0] * 30), bytearray(24))
    def test_well_formed_controls(self):
        out = bytearray(24)
        self.assertEqual(m.widen(bytes([0, 7]) + bytes(30), out), 0)
        self.assertEqual(out[1], 7)
        out = bytearray(24)
        self.assertEqual(
            m.widen(bytearray([0, 7]) + bytearray(30), out), 0)
        self.assertEqual(out[1], 7)

if __name__ == "__main__":
    unittest.main()
