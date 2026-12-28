import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import snapshot_consumer_97b0_115 as m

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
    def test_membership_spellings_refused(self):
        links = [(1, 7)] + [(m.WALKER, 0)] * 4
        with self.assertRaises(ValueError):
            m.select_slot_now(Evil(links))
        with self.assertRaises(ValueError):
            m.build_map(Evil([0] * 9), 0, 0)
    def test_well_formed_controls(self):
        links = [(1, 7)] + [(m.WALKER, 0)] * 4
        self.assertEqual(m.select_slot_now(links), 7)
        self.assertEqual(m.select_slot_now(tuple(links)), 7)
        self.assertEqual(len(m.build_map([0] * 9, 0, 0)), 10)
        self.assertEqual(len(m.build_map((0,) * 9, 0, 0)), 10)

if __name__ == "__main__":
    unittest.main()
