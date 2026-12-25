import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

TOOLS = (hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node115_consensus_timeout_flow, node_runtime_clap_arg_display_115,)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class RepPrefixGuardTests(unittest.TestCase):
    def test_f2_f3_prefixes_are_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for prefix in (0xF2, 0xF3):
                    for raw in ([prefix, 0x48, 0x0F, 0xAF, 0xC3],
                                [prefix, 0x48, 0x0F, 0xA4, 0xC3, 0x04],
                                [prefix, 0x48, 0x0F, 0xAC, 0xC3, 0x04],
                                [prefix, 0x48, 0x0F, 0xAD, 0xC3]):
                        with self.assertRaises(tool.EvidenceError):
                            tool.decode(window(raw), 0)

    def test_plain_and_opsize_forms_still_decode(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x48, 0x0F, 0xAF, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("imul2", 8))
                row = tool.decode(window([0x66, 0x0F, 0xAF, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("imul2", 2))
                row = tool.decode(window([0x48, 0x0F, 0xA4, 0xC3, 0x04]), 0)
                self.assertEqual((row.op, row.width), ("shld", 8))
                row = tool.decode(window([0x48, 0x0F, 0xAC, 0xC3, 0x04]), 0)
                self.assertEqual((row.op, row.width), ("shrd", 8))
                row = tool.decode(window([0x48, 0x0F, 0xAD, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("shrd", 8))


if __name__ == "__main__":
    unittest.main()
