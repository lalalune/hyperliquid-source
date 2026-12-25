import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import mid_market_order_builder_115  # noqa: E402

MODS = (bole_index_writer_115, mid_market_order_builder_115)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


class MovzxHighByteTests(unittest.TestCase):
    def test_no_rex_high_byte_source_rejected(self):
        for mod in MODS:
            for raw in ([0x0F, 0xB6, 0xC4], [0x0F, 0xB6, 0xC7]):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, raw)

    def test_rex_low_byte_source_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x40, 0x0F, 0xB6, 0xC4])
            self.assertEqual((ins.op, ins.a, ins.b, ins.cc, ins.size),
                             ("movzx", ("r", 0), ("r", 4), 1, 4))

    def test_word_source_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x0F, 0xB7, 0xC4])
            self.assertEqual((ins.op, ins.a, ins.b, ins.cc, ins.size),
                             ("movzx", ("r", 0), ("r", 4), 2, 3))

    def test_low_byte_and_memory_sources_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x0F, 0xB6, 0xC0])
            self.assertEqual((ins.op, ins.b, ins.cc), ("movzx", ("r", 0), 1))
            ins = dec(mod, [0x0F, 0xB6, 0x00])
            self.assertEqual(ins.op, "movzx")
            self.assertEqual(ins.b[0], "m")


if __name__ == "__main__":
    unittest.main()
