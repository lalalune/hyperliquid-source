import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115  # noqa: E402
import const_name_flow_115  # noqa: E402
import evm_blake2f_compress115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402

MODULES = (consensus_signer_front_115, const_name_flow_115, evm_blake2f_compress115, evm_keccak_ripemd_115)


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
