import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import take_record_4e420_115 as m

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


class EvilFloat(float, metaclass=_Meta):
    pass

class ExactOperands(unittest.TestCase):
    def test_membership_spelling_refused(self):
        dest = m.Record(pointer=EvilFloat(0.0))
        with self.assertRaises(ValueError):
            m.move_assign(dest, m.Record(), lambda ptr: None)
    def test_well_formed_controls(self):
        dest = m.Record(pointer="tok")
        deleted = []
        m.move_assign(dest, m.Record(value=3), deleted.append)
        self.assertEqual(deleted, ["tok"])
        dest = m.Record(pointer=0)
        m.move_assign(dest, m.Record(), lambda ptr: None)

if __name__ == "__main__":
    unittest.main()
