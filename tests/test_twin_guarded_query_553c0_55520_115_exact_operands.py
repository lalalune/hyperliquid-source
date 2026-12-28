import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import twin_guarded_query_553c0_55520_115 as m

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
    def run_query(self, ptr):
        holder = m.Holder("flag")
        out = m.Triple()
        return m.guarded_query(
            holder, out, lambda *args: m.Triple(1, 2, ptr),
            None, None, None, None)

    def test_membership_spelling_not_refused_as_bool_float(self):
        # A pointer token whose class metaclass __eq__ answers True
        # is not a bool/float; membership wrongly refused it.
        token = Evil()
        self.assertIs(self.run_query(token).ptr, token)

    def test_well_formed_controls(self):
        self.assertEqual(self.run_query("tok").ptr, "tok")
        with self.assertRaises(ValueError):
            self.run_query(1.5)
        with self.assertRaises(ValueError):
            self.run_query(True)

if __name__ == "__main__":
    unittest.main()
