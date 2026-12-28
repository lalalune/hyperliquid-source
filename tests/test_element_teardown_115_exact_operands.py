import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import element_teardown_115 as m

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
        vector = {"begin": 0, "end": 0, "cap": 0, "elements": []}
        with self.assertRaises(ValueError):
            m.destroy_loop_vector(vector, 8, Evil([]))
    def test_well_formed_controls(self):
        vector = {"begin": 0, "end": 0, "cap": 0, "elements": []}
        self.assertEqual(m.destroy_loop_vector(vector, 8, []), ([], []))
        self.assertEqual(m.destroy_loop_vector(vector, 8, ()), ([], []))

if __name__ == "__main__":
    unittest.main()
