"""Controls for the two reset sites and one-field threshold reader."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11362-alert-holder"
spec = importlib.util.spec_from_file_location("alert_owner", PACKET / "check.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
import unwind_compare_115 as uc


class Screen(unittest.TestCase):
    def test_candidates(self):
        report = v.screen(ROOT / "research/work-items")
        self.assertEqual(report, json.loads((PACKET / "offline.log").read_bytes())["screen"])


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "requires node #115")
class AlertHolder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = uc.load_target()

    def test_holder(self):
        report = v.holds(self.image)
        self.assertEqual(report["holder_offset"]+report["stored_offset"], report["multiplier_offset"])

    def test_mutations(self):
        image = self.image

        class Changed:
            fdes, slots, data = image.fdes, image.slots, image.data
            _offset = image._offset

            def body(self, start, size):
                raw = bytearray(image.body(start, size))
                if start <= pc < start+size:
                    raw[pc-start] ^= 1
                return bytes(raw)

        for pc in (0x59db91c, 0x59dbbb5, 0x57d3423, 0x59db5fe, 0x5258006, 0x526d69f, 0x47613cf):
            with self.subTest(pc=hex(pc)), self.assertRaises((ValueError, KeyError)):
                v.holds(Changed())


if __name__ == "__main__":
    unittest.main()
