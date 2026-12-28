import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import probe_lookup_115 as m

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
    def test_membership_spellings_refused(self):
        with self.assertRaises(ValueError):
            m.hash115(Evil([65]), 0)
        with self.assertRaises(ValueError):
            m.probe_check(Evil([0]), 1, 0, 0)
    def test_well_formed_controls(self):
        self.assertEqual(m.hash115(b"A", 0), m.hash115(bytearray(b"A"), 0))
        self.assertEqual(m.probe_check([0], 1, 0, 0), False)
        self.assertEqual(m.probe_check((0,), 1, 0, 0), False)

if __name__ == "__main__":
    unittest.main()
