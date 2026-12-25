import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_push_115  # noqa: E402
import transport_fmt_template_115  # noqa: E402

PAD = bytes([0x90] * 16)


def dec_push(raw):
    return ledger_push_115.decode_one(bytes(raw) + PAD, 0, 0x1000)


def dec_tr(raw):
    va, mn, ops, nxt = transport_fmt_template_115.Decoder(bytes(raw) + PAD, 0x1000).decode(0)
    return mn, ops, nxt - va


class Imm16Tests(unittest.TestCase):
    def test_imul_imm16(self):
        ins = dec_push([0x66, 0x69, 0xC3, 0x34, 0x12])
        self.assertEqual((ins.op, ins.size, ins.width, ins.ops[-1]),
                         ("imul", 5, 16, ("i", 0x1234)))
        self.assertEqual(dec_tr([0x66, 0x69, 0xC3, 0x34, 0x12]),
                         ("imul", [("r", 0, 2), ("r", 3, 2), ("i", 0x1234)], 5))
        self.assertEqual(dec_tr([0x66, 0x69, 0xC3, 0x00, 0x80])[1][-1], ("i", 0x8000))

    def test_group1_and_mov_rm_imm16(self):
        ins = dec_push([0x66, 0x81, 0xC3, 0x34, 0x12])
        self.assertEqual((ins.op, ins.size, ins.ops[-1]), ("add", 5, ("i", 0x1234)))
        ins = dec_push([0x66, 0xC7, 0xC3, 0x34, 0x12])
        self.assertEqual((ins.op, ins.size, ins.ops[-1]), ("mov", 5, ("i", 0x1234)))
        self.assertEqual(dec_tr([0x66, 0x81, 0xC3, 0x34, 0x12]),
                         ("add", [("r", 3, 2), ("i", 0x1234)], 5))
        mn, ops, size = dec_tr([0x66, 0xF7, 0xC3, 0x34, 0x12])
        self.assertEqual((ops[-1], size), (("i", 0x1234), 5))
        # transport C7 already sizes by operand width
        self.assertEqual(dec_tr([0x66, 0xC7, 0xC3, 0x34, 0x12]),
                         ("mov", [("r", 3, 2), ("i", 0x1234)], 5))

    def test_mov_r_imm16(self):
        ins = dec_push([0x66, 0xB8, 0x34, 0x12])
        self.assertEqual((ins.op, ins.size, ins.width, ins.ops),
                         ("mov", 4, 16, (("r", 0, 16), ("i", 0x1234))))
        self.assertEqual(dec_tr([0x66, 0xB8, 0x34, 0x12]),
                         ("mov", [("r", 0, 2), ("i", 0x1234)], 4))

    def test_imm32_controls_unchanged(self):
        ins = dec_push([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((ins.size, ins.width, ins.ops[-1]), (6, 32, ("i", 0x12345678)))
        ins = dec_push([0x66, 0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
        self.assertEqual((ins.size, ins.width, ins.ops[-1]), (11, 64, ("i", 0x12345678)))
        self.assertEqual(dec_tr([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12]),
                         ("imul", [("r", 0, 4), ("r", 3, 4), ("i", 0x12345678)], 6))
        self.assertEqual(dec_tr([0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12]),
                         ("imul", [("r", 0, 8), ("r", 3, 8), ("i", 0x12345678)], 8))
        self.assertEqual(dec_tr([0xB8, 0x78, 0x56, 0x34, 0x12]),
                         ("mov", [("r", 0, 4), ("i", 0x12345678)], 5))


if __name__ == "__main__":
    unittest.main()
