import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import re011_storage_key_suffix115 as m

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
    def test_membership_spellings_refused_at_guards(self):
        with self.assertRaisesRegex(
                ValueError, "verify requires exact bytes/None"):
            m.verify(data=Evil([0]), vectors="")
        with self.assertRaisesRegex(
                ValueError, "verify requires exact bytes/None"):
            m.verify(data=b"", vectors=Evil())
        with self.assertRaisesRegex(
                ValueError, "_hex_bytes requires exact"):
            m._hex_bytes("x", "00", Evil())
    def test_well_formed_controls(self):
        self.assertEqual(m._hex_bytes("x", "00", 1), b"\x00")
        self.assertEqual(m._hex_bytes("x", "00", None), b"\x00")
        with self.assertRaisesRegex(ValueError, "wrong node115 size"):
            m.verify(data=b"", vectors="")

if __name__ == "__main__":
    unittest.main()
