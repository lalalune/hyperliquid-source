"""Controls for the spot receiver and the three UserTokenState expecting bodies."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-spot-owner-115"
spec = importlib.util.spec_from_file_location("fee_spot_owner", PACKET / "check.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class FeeScope(unittest.TestCase):
    def test_scenario(self):
        self.assertEqual(v.proposed(v.ITEMS / "RE-001-node115-identity-gate-scopes"),
                         {"functions": 477, "bytes": 735311, "scope_only": True})


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "requires node #115")
class SpotReceiver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()

    def test_replay(self):
        self.assertEqual(v.review(self.image)["first_argument"], "SpotClearinghouse")

    def test_wrong_receiver(self):
        code = v.decode(self.image, v.WRITER, 4750)
        pc = v.WRITER + 0xc59
        decoder = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
        decoder.detail = True
        # Redirect the reload into RBP from [rsp] to [rsp+rcx].
        code[pc], = decoder.disasm(bytes.fromhex("488b2c0c"), pc)
        with self.assertRaisesRegex(ValueError, "receiver provenance"):
            v.trace(code)

    def test_bad_type_name(self):
        with self.assertRaisesRegex(ValueError, "literal"):
            v.text(self.image, 0x7b9c22, b"struct UserTokenStatX")


if __name__ == "__main__":
    unittest.main()
