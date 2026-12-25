import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_maps_115  # noqa: E402
import ledger_push_115  # noqa: E402

MODULES = (ledger_maps_115, ledger_push_115)


def decode(module, code):
    return module.decode_one(bytes(code) + b"\x90" * 16, 0, 0x1000)


class LeaRegisterOperandTests(unittest.TestCase):
    def test_lea_rejects_register_source(self):
        # LEA r, r/m requires a memory source; mod=3 is #UD.
        for module in MODULES:
            for code in ([0x8D, 0xC0], [0x48, 0x8D, 0xFF], [0x66, 0x8D, 0xD8], [0x4C, 0x8D, 0xC0]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_lea_memory_source_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x8D, 0x00])
            self.assertEqual((row.op, row.ops, row.width), ("lea", (("r", 0, 32), ("m", 0, None, 1, 0, False, 32)), 32))
            row = decode(module, [0x48, 0x8D, 0x45, 0x00])
            self.assertEqual((row.op, row.ops, row.width), ("lea", (("r", 0, 64), ("m", 5, None, 1, 0, False, 64)), 64))


if __name__ == "__main__":
    unittest.main()
