import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import key_value_lookup_115 as m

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
            m.lookup_id({"count": 21, "bucket_count": 1,
                         "buckets": Evil([None])}, b"k", 0)
    def test_well_formed_controls(self):
        self.assertIsNone(m.lookup_id(
            {"count": 21, "bucket_count": 1, "buckets": [None]}, b"k", 0))
        self.assertIsNone(m.lookup_id(
            {"count": 21, "bucket_count": 1, "buckets": (None,)}, b"k", 0))

if __name__ == "__main__":
    unittest.main()
