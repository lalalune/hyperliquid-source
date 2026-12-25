import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115  # noqa: E402
import transport_poll_shells_115  # noqa: E402

PAD = bytes([0x90] * 16)


def dec_poll(raw):
    return transport_poll_shells_115.decode(bytes(raw) + PAD, 0x1000)


def dec_fmt(raw):
    va, mn, ops, nxt = transport_fmt_template_115.Decoder(bytes(raw) + PAD, 0x1000).decode(0)
    return mn, ops, nxt - va


class MovzxR16Tests(unittest.TestCase):
    def test_movzx_r16_destination_width(self):
        # 66 0f b6 c8: movzx cx, al -- 16-bit destination, upper bits preserved
        ins = dec_poll([0x66, 0x0F, 0xB6, 0xC8])
        self.assertEqual((ins.op, ins.size, ins.length), ("movzx8", 2, 4))
        self.assertEqual(dec_fmt([0x66, 0x0F, 0xB6, 0xC8]),
                         ("movzx", [("r", 1, 2), ("r", 0, 1)], 4))
        # 66 0f b7 c8: movzx cx, ax (fmt decoder also covers the word source)
        self.assertEqual(dec_fmt([0x66, 0x0F, 0xB7, 0xC8]),
                         ("movzx", [("r", 1, 2), ("r", 0, 2)], 4))

    def test_movzx_r16_execution_preserves_upper_bits(self):
        class Image:
            def read(self, va, n):
                code = bytes([0x66, 0x0F, 0xB6, 0xC8, 0xC3]) + PAD
                return code[va - 0x1000:va - 0x1000 + n]

        machine = transport_poll_shells_115.Machine(Image(), {}, {})
        machine.reg[0] = 0x5A
        machine.reg[1] = 0xDEADBEEF12345678
        try:
            machine.run(0x1000)
        except Exception:
            pass  # ret handling is outside this check; register state is the point
        self.assertEqual(machine.reg[1], 0xDEADBEEF1234005A)

    def test_movzx_wider_controls_unchanged(self):
        ins = dec_poll([0x0F, 0xB6, 0xC8])  # movzx ecx, al
        self.assertEqual((ins.op, ins.size, ins.length), ("movzx8", 4, 3))
        ins = dec_poll([0x48, 0x0F, 0xB6, 0xC8])  # movzx rcx, al
        self.assertEqual((ins.op, ins.size, ins.length), ("movzx8", 8, 4))
        self.assertEqual(dec_fmt([0x0F, 0xB6, 0xC8]),
                         ("movzx", [("r", 1, 4), ("r", 0, 1)], 3))
        self.assertEqual(dec_fmt([0x48, 0x0F, 0xB7, 0xC8]),
                         ("movzx", [("r", 1, 8), ("r", 0, 2)], 4))


if __name__ == "__main__":
    unittest.main()
