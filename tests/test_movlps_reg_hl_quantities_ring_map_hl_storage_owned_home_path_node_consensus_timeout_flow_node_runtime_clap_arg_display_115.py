import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

MODULES = (hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node115_consensus_timeout_flow, node_runtime_clap_arg_display_115,)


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


if __name__ == "__main__":
    unittest.main()
