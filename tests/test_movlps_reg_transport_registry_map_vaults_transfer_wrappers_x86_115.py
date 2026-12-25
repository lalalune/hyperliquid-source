import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_registry_map_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
import x86_115  # noqa: E402

MODULES = (transport_registry_map_115, vaults_transfer_wrappers_115, x86_115,)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovlpsStoreTests(unittest.TestCase):
    def test_movlps_store_rejects_register_destination(self):
        for module in MODULES:
            for code in ([0x0F, 0x13, 0xC0], [0x0F, 0x13, 0xC8], [0x0F, 0x13, 0xF8]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_movlps_store_memory_destination_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x13, 0x00])
            self.assertEqual((row.op, row.b, row.width), ("movq", ("x", 0), 8))
            self.assertEqual(row.a[0], "m")
            row = decode(module, [0x0F, 0x13, 0x45, 0x00])
            self.assertEqual((row.op, row.b, row.width), ("movq", ("x", 0), 8))
            self.assertEqual(row.a[0], "m")

    def test_psrlw_psllw_reject_memory_destination(self):
        for code in ([0x66, 0x0F, 0x71, 0x10, 5], [0x66, 0x0F, 0x71, 0x30, 5]):
            with self.assertRaises(x86_115.EvidenceError):
                decode(x86_115, code)
        row = decode(x86_115, [0x66, 0x0F, 0x71, 0xD0, 5])
        self.assertEqual((row.op, row.a, row.b, row.width), ("psrlw", ("x", 0), ("i", 5), 16))
        row = decode(x86_115, [0x66, 0x0F, 0x71, 0xF0, 5])
        self.assertEqual((row.op, row.a, row.b, row.width), ("psllw", ("x", 0), ("i", 5), 16))


if __name__ == "__main__":
    unittest.main()
