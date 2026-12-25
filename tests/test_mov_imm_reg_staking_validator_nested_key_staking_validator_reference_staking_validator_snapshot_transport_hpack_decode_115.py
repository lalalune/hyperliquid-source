import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402

MODULES = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovImmGroupTests(unittest.TestCase):
    def test_mov_imm_rejects_nonzero_reg_field(self):
        for module in MODULES:
            for code in ([0xC6, 0xC8, 0x12], [0xC7, 0xF8, 1, 0, 0, 0], [0xC6, 0x08, 0x12]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_mov_imm_zero_reg_field_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0xC6, 0x00, 0x12])
            self.assertEqual((row.op, row.a, row.b, row.width), ("mov", ("m", 0, None, 1, 0, False), ("i", 0x12), 1))
            row = decode(module, [0xC7, 0xC0, 1, 0, 0, 0])
            self.assertEqual((row.op, row.a, row.b, row.width), ("mov", ("r", 0), ("i", 1), 4))


if __name__ == "__main__":
    unittest.main()
