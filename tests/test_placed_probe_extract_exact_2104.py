import importlib.util
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-internal-placed-insert"
spec = importlib.util.spec_from_file_location("probe_insert_2104", PACKET / "probe_insert.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Obj:
    def __init__(self, rels, size=16):
        self.rels = rels
        self.size = size
    def body(self, sh, pos, size):
        return bytes(size), tuple((k - pos, 4) for k in sorted(self.rels)
                                   if pos <= k < pos + size)
    def relocations(self, sh):
        return self.rels
    def symbol(self, sym):
        return sym
    def frame(self, sh, pos):
        return {k: (self.size if k == "range" else b"") for k in v.u.FIELDS}


def hit(rels):
    return (Obj(rels), "wrapper", 1, 0x100, 16)


class ExtractExact(unittest.TestCase):
    def test_crossing_field_refused(self):
        with self.assertRaisesRegex(ValueError, "crosses the function end"):
            v.extract(hit({0x10e: (4, "inner", -4)}))

    def test_wrong_kind_and_addend_refused(self):
        with self.assertRaisesRegex(ValueError, "not a 4-byte"):
            v.extract(hit({0x104: (1, "inner", -4)}))
        with self.assertRaisesRegex(ValueError, "addend is not -4"):
            v.extract(hit({0x104: (9, "inner", 0)}))

    def test_overlapping_fields_refused(self):
        with self.assertRaisesRegex(ValueError, "fields overlap"):
            v.extract(hit({0x104: (4, "a", -4), 0x106: (9, "b", -4)}))

    def test_recorded_shape_accepted(self):
        data, row = v.extract(hit({0x104: (4, "a", -4), 0x10c: (9, "b", -4)}))
        self.assertEqual([f["offset"] for f in row["fields"]], [4, 12])


if __name__ == "__main__":
    unittest.main()
