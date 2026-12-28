import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import fragmented_tombstone_construction_115 as m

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


class ExactOperands(unittest.TestCase):
    def test_membership_spelling_refused(self):
        with self.assertRaises(ValueError):
            m.split_by_snapshot(m.FragmentList(0, 0, []), 0, Evil([]), 0)
    def test_well_formed_controls(self):
        self.assertEqual(
            m.split_by_snapshot(m.FragmentList(0, 0, []), 0, [], 0), {})
        self.assertEqual(
            m.split_by_snapshot(m.FragmentList(0, 0, []), 0, (), 0), {})

if __name__ == "__main__":
    unittest.main()
