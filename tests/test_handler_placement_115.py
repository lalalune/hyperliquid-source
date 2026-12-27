"""Static controls for the arm-10 object, independent peer roles and helper choices."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-handler-placement-115"
spec = importlib.util.spec_from_file_location("handler_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class HandlerPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.inputs = v.inputs()
        cls.expected = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        data, report = v.calculate(self.image)
        self.assertEqual(data, self.expected)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((report["raw_before"], report["raw_after"]), (4277, 4455))
        self.assertEqual(sorted((r["minimum"], len(r["choices"])) for r in report["candidates"].values()),
                         [(0, 3), (0, 3), (0, 4), (0, 29), (3, 2)])

    def test_no_handler_input(self):
        image = self.image

        class Withheld:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                if start < v.END and start + size > v.START:
                    raise AssertionError("handler read")
                return image.body(start, size)

        data, _ = v.predict(Withheld(), self.inputs)
        self.assertEqual(data, self.expected)

    def test_strict_present_has_no_match(self):
        model, = [obj for n, obj in self.inputs[2].items() if "7present" in n]
        with self.assertRaisesRegex(ValueError, "no matching FDE"):
            v.best(self.image, v.START, model)

    def test_peer_change(self):
        image = self.image

        class BadPeer:
            fdes = image.fdes

            def body(self, start, size):
                data = bytearray(image.body(start, size))
                data[306] ^= 1
                return data

        with self.assertRaisesRegex(ValueError, "child peer"):
            v.peer(BadPeer())

    def test_changed_nonfield_survives(self):
        raw, *rest = self.inputs
        changed = bytearray(raw)
        changed[16] ^= 1
        data, _ = v.predict(self.image, (changed, *rest))
        self.assertEqual([i for i, (x, y) in enumerate(zip(self.expected, data)) if x != y], [16])

    def test_conflicting_helper(self):
        image = self.image

        class BadHelper:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                data = bytearray(image.body(start, size))
                if start == 0x2d9a810:
                    data[193] ^= 1
                return data

        with self.assertRaisesRegex(ValueError, "conflicting bindings"):
            v.predict(BadHelper(), self.inputs)


if __name__ == "__main__":
    unittest.main()
