import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402

MODULES = (action_wire_nonce_admission_115, hl_quantities_deploy_dispatch_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovzxHighByteTests(unittest.TestCase):
    def test_movzx_byte_source_rejects_high_byte_registers(self):
        for module in MODULES:
            for code in ([0x0F, 0xB6, 0xC4], [0x0F, 0xB6, 0xC7]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_movzx_other_sources_still_decode(self):
        for module in MODULES:
            row = decode(module, [0x40, 0x0F, 0xB6, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 4), 1))
            row = decode(module, [0x0F, 0xB7, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 4), 2))
            row = decode(module, [0x0F, 0xB6, 0xC0])
            self.assertEqual((row.op, row.b, row.cc), ("movzx", ("r", 0), 1))


if __name__ == "__main__":
    unittest.main()
