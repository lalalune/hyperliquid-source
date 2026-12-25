import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODULES = (staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovhlpsMovlhpsTests(unittest.TestCase):
    def test_register_forms_decode_as_movhlps_movlhps(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x12, 0xC8])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movhlps", ("x", 1), ("x", 0), 8))
            row = decode(module, [0x0F, 0x16, 0xC8])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movlhps", ("x", 1), ("x", 0), 8))

    def test_memory_forms_still_decode_as_movlps_movhps(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x12, 0x00])
            self.assertEqual((row.op, row.a, row.width), ("movlps", ("x", 0), 8))
            self.assertEqual(row.b[0], "m")
            row = decode(module, [0x0F, 0x16, 0x00])
            self.assertEqual((row.op, row.a, row.width), ("movhps", ("x", 0), 8))
            self.assertEqual(row.b[0], "m")


if __name__ == "__main__":
    unittest.main()
