import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import filter_policy_registrations_115 as m

class _Meta(type):
    def __eq__(cls, other):
        return True
    __hash__ = type.__hash__

class Evil(metaclass=_Meta):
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


class EvilFloat(metaclass=_Meta):
    def __float__(self):
        return 1.5

class ExactOperands(unittest.TestCase):
    def test_membership_spelling_refused(self):
        with self.assertRaises(ValueError):
            m.Policy("P", 8, 0x1000, bits=EvilFloat())
    def test_well_formed_controls(self):
        self.assertEqual(m.Policy("P", 8, 0x1000, bits=1.5).bits, 1.5)
        self.assertEqual(m.Policy("P", 8, 0x1000, bits=2).bits, 2.0)

if __name__ == "__main__":
    unittest.main()
