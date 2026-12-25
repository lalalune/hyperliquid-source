import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_consensus_timeout_flow  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

MODULES = (node115_consensus_timeout_flow, node_runtime_clap_arg_display_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovsxHighByteTests(unittest.TestCase):
    def test_movsx_byte_source_rejects_high_byte_registers(self):
        for module in MODULES:
            for code in ([0x0F, 0xBE, 0xC4], [0x0F, 0xBE, 0xC7]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_movsx_other_sources_still_decode(self):
        for module in MODULES:
            row = decode(module, [0x40, 0x0F, 0xBE, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movsx", ("r", 4), 1))
            row = decode(module, [0x0F, 0xBF, 0xC4])
            self.assertEqual((row.op, row.b, row.cc), ("movsx", ("r", 4), 2))
            row = decode(module, [0x0F, 0xBE, 0xC0])
            self.assertEqual((row.op, row.b, row.cc), ("movsx", ("r", 0), 1))


if __name__ == "__main__":
    unittest.main()
