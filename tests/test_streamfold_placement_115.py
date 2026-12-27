"""Recording stream fold controls for #3924."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-streamfold-placement-115"
spec = importlib.util.spec_from_file_location("streamfold_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class StreamFold(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw, cls.fields, cls.sites = v.load()

    def test_replay(self):
        linked, report = v.calculate(self.image)
        self.assertEqual((report["raw_before"], report["raw_after"]), (1496, 1574))
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(linked, (PACKET / "linked.bin").read_bytes())

    def test_no_fold(self):
        image = self.image

        class Withheld:
            fdes, slots = image.fdes, image.slots

            def body(self, start, size):
                if start < v.END and start+size > v.START:
                    raise AssertionError("fold read")
                return image.body(start, size)

        self.assertEqual(v.predict(Withheld())[0], (PACKET / "linked.bin").read_bytes())

    def test_self_witness(self):
        bad = copy.deepcopy(self.sites)
        bad["copy"][0] = (v.START, v.START+79)
        with self.assertRaisesRegex(ValueError, "fold excluded"):
            v.resolve(self.image, bad)

    def test_swap_direct_calls(self):
        bad = copy.deepcopy(self.sites)
        bad["hash"][1] = bad["find"][1]
        with self.assertRaisesRegex(ValueError, "inconsistent peer"):
            v.resolve(self.image, bad)

    def test_wrong_single(self):
        bad = copy.deepcopy(self.sites)
        bad["result_drop"][0] = bad["describe"][0]
        with self.assertRaisesRegex(ValueError, "single-site"):
            v.resolve(self.image, bad)

    def test_slot_vs_code(self):
        bindings, _ = v.resolve(self.image, self.sites)
        bindings["record"] = bindings["route"]
        with self.assertRaisesRegex(ValueError, "operand kind"):
            v.place(self.raw, self.fields, bindings)


if __name__ == "__main__":
    unittest.main()
