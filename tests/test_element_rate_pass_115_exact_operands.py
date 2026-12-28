import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import element_rate_pass_115 as m

class _Meta(type):
    def __eq__(cls, other):
        return True
    __hash__ = type.__hash__

class Evil(metaclass=_Meta):
    """Not a list/tuple/int/float, but type(Evil) == anything, so a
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
    def __float__(self):
        return 1.5
    def __ge__(self, other):
        return False
    def __lt__(self, other):
        return True
    def __int__(self):
        return 1


class ExactOperands(unittest.TestCase):
    def test_membership_spellings_refused(self):
        with self.assertRaises(ValueError):
            m.make_obj(groups=Evil([]))
        obj = m.make_obj(f88=1, f90=1, f98=1, fa0=1, count=1,
                         groups=[Evil([m.make_element(e10=5)])])
        with self.assertRaises(ValueError):
            m.apply_element_rate_pass(obj)
    def test_well_formed_controls(self):
        self.assertEqual(m.make_obj(groups=[])["groups"], [])
        self.assertEqual(m.make_obj(groups=[[]])["groups"], [[]])

if __name__ == "__main__":
    unittest.main()
