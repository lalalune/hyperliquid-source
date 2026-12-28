import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import per_group_materialize_115 as m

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


ELT = {"f00": 0, "f08": 0, "f10": 0, "f18": 0, "f20": 0,
       "seg1": b"A", "seg2": b"B"}

class ExactOperands(unittest.TestCase):
    def test_membership_spellings_refused(self):
        with self.assertRaises(ValueError):
            m.materialize({}, {"byte_span": 8, "elements": Evil([ELT])},
                          lambda size: "buf")
        bad = dict(ELT, seg1=Evil([65]))
        with self.assertRaises(ValueError):
            m.materialize({}, {"byte_span": 8, "elements": [bad]},
                          lambda size: "buf")
    def test_well_formed_controls(self):
        out = {}
        result = m.materialize(
            out, {"byte_span": 8, "elements": [ELT]}, lambda size: "buf")
        self.assertEqual(result["concats"], [b"AB"])
        result = m.materialize(
            {}, {"byte_span": 8, "elements": (ELT,)}, lambda size: "buf")
        self.assertEqual(result["concats"], [b"AB"])

if __name__ == "__main__":
    unittest.main()
