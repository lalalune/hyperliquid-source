import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402

MODULES = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class SetccGroupTests(unittest.TestCase):
    def test_setcc_rejects_nonzero_reg_field(self):
        for module in MODULES:
            for code in ([0x0F, 0x94, 0xC8], [0x0F, 0x9F, 0xF8], [0x0F, 0x90, 0x08]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_setcc_zero_reg_field_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x94, 0xC0])
            self.assertEqual((row.op, row.a, row.width, row.cc), ("set", ("r", 0), 1, 4))
            row = decode(module, [0x0F, 0x90, 0x00])
            self.assertEqual((row.op, row.a, row.width, row.cc), ("set", ("m", 0, None, 1, 0, False), 1, 0))


if __name__ == "__main__":
    unittest.main()
