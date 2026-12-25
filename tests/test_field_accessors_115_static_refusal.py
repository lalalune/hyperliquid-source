import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import field_accessors_115 as m
class _BadRepr:
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr must not run")
class StaticRefusal(unittest.TestCase):
    def test_refusal_does_not_repr_rejected_value(self):
        _BadRepr.calls = 0
        for fn in (lambda: m.get_field70({0x70: _BadRepr()}),
                   lambda: m.get_field18({0x18: _BadRepr()}),
                   lambda: m.raise_field70({0x70: 1}, _BadRepr())):
            with self.assertRaises(ValueError): fn()
        self.assertEqual(_BadRepr.calls, 0)
    def test_well_formed_preserved(self):
        self.assertEqual(m.get_field70({0x70: 0x1_0000_0005}), 5)
        self.assertEqual(m.get_field18({0x18: 7}), 7)
        obj = {0x70: 3}; m.raise_field70(obj, 9)
        self.assertEqual(obj[0x70], 9)
if __name__ == "__main__": unittest.main()
