"""#115 RE-004 upper-address activation comparison and corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-004-i3908-b-activation"
SPEC = importlib.util.spec_from_file_location("verify_activation", PACKET / "verify.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


class UpperActivation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_complete_fdes_and_registry(self):
        check.verify(self.bodies)

    def test_distinct_layouts_cannot_be_substituted(self):
        with self.assertRaisesRegex(ValueError, "raw differences"):
            check.compare(self.bodies[:100], self.bodies[100:])

    def test_no_mask_or_prefix_credit(self):
        for start in (0, 100):
            body = self.bodies[start:start + 100]
            with self.assertRaisesRegex(ValueError, "incomplete extent"):
                check.compare(body, body[:-1])
            for i in range(len(body)):
                changed = bytearray(body)
                changed[i] ^= 1
                with self.assertRaisesRegex(ValueError, "raw differences"):
                    check.compare(body, changed)

    def test_caller_retargeting(self):
        image = check.NODE.read_bytes()
        delta = check.text_offset(image)
        for _, target, _, site in check.CASES:
            call = bytearray(image[site + delta:site + delta + 5])
            self.assertEqual(check.caller_target(call, site), target)
            call[1] ^= 1
            self.assertNotEqual(check.caller_target(call, site), target)
            call[0] = 0
            with self.assertRaisesRegex(ValueError, "direct call"):
                check.caller_target(call, site)


if __name__ == "__main__":
    unittest.main()
