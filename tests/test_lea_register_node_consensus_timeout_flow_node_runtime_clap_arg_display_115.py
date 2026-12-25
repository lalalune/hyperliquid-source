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


class LeaRegisterOperandTests(unittest.TestCase):
    def test_lea_rejects_register_source(self):
        for module in MODULES:
            for code in ([0x8D, 0xC0], [0x48, 0x8D, 0xFF], [0x8D, 0xFF]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_lea_memory_source_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x8D, 0x00])
            self.assertEqual((row.op, row.a, row.b), ("lea", ("r", 0), ("m", 0, None, 1, 0, False)))
            row = decode(module, [0x8D, 0x3F])
            self.assertEqual((row.op, row.a, row.b), ("lea", ("r", 7), ("m", 7, None, 1, 0, False)))
            row = decode(module, [0x48, 0x8D, 0x45, 0x00])
            self.assertEqual((row.op, row.a, row.b, row.width), ("lea", ("r", 0), ("m", 5, None, 1, 0, False), 8))


if __name__ == "__main__":
    unittest.main()
