"""Controls for target-assisted placement of the arm-10 plan."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-plan-placement-115"
spec = importlib.util.spec_from_file_location("plan_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class PlanPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.obj = v.inputs()
        cls.linked = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        data, report = v.calculate(self.image)
        self.assertEqual(data, self.linked)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((report["raw_before"], report["raw_after"]), (1736, 1854))
        self.assertEqual((len(report["search_choices"]), len(report["grow_aliases"])), (17, 6))

    def test_withheld(self):
        image = self.image

        class Restricted:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                if start < v.END and start+size > v.START:
                    raise AssertionError("plan read")
                return image.body(start, size)

        data, _ = v.predict(Restricted(), self.obj)
        self.assertEqual(data, self.linked)

    def test_corrupt_visitor(self):
        image = self.image

        class Changed:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                data = bytearray(image.body(start, size))
                if start == 0x389c720:
                    data[0x1b2] ^= 1
                return data

        with self.assertRaisesRegex(ValueError, "anchor identity"):
            v.user_slots(Changed())

    def test_conflicting_nested_symbol(self):
        image = self.image

        class Changed:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                data = bytearray(image.body(start, size))
                if start == 0x3ddcac0:
                    data[21] ^= 1
                return data

        with self.assertRaisesRegex(ValueError, "symbol conflict"):
            v.predict(Changed(), self.obj)

    def test_changed_nonfield(self):
        (raw, fields), helpers = self.obj
        bad = bytearray(raw)
        bad[10] ^= 1
        data, _ = v.predict(self.image, ((bad, fields), helpers))
        self.assertEqual([i for i, (x, y) in enumerate(zip(data, self.linked)) if x != y], [10])


if __name__ == "__main__":
    unittest.main()
