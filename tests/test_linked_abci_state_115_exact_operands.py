import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import linked_abci_state_115 as m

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
            m.render({"a": Evil()})
        with self.assertRaises(ValueError):
            m.render({"a": [Evil([1])]})
    def test_well_formed_controls(self):
        self.assertIn(b'"a": 1', m.render({"a": 1}))
        self.assertIn(b'"a": "x"', m.render({"a": "x"}))
        self.assertIn(b'"a": true', m.render({"a": True}))
        self.assertIn(b'"a": null', m.render({"a": None}))

if __name__ == "__main__":
    unittest.main()
