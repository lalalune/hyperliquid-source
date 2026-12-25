import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115 as fmt  # noqa: E402
import transport_poll_shells_115 as poll  # noqa: E402

PAD = bytes([0x90] * 16)
M64 = (1 << 64) - 1


def fmt_run(raw, regs):
    code = bytes(raw) + bytes([0xC3])
    dec = fmt.Decoder(code + PAD, 0x1000)
    insns, pos = [], 0
    while pos < len(code):
        ins = dec.decode(pos)
        insns.append(ins)
        pos = ins[3] - 0x1000
    m = fmt.Machine(insns, None, {})
    for idx, val in regs.items():
        m.setreg(idx, val & M64)
    m.regs[4] = fmt.RAM + 0x8000
    m.known[4] = M64
    # ret pops the return address from RAM; RET_MAGIC ends the run
    import evm_amount_scale as eng
    m.store(fmt.RAM + 0x8000, 8, eng.RET_MAGIC)
    m.run(0x1000)
    return m


class _Img:
    def __init__(self, code):
        self.code = bytes(code) + PAD

    def read(self, va, size):
        return self.code[va - 0x1000:va - 0x1000 + size]


def poll_run(raw, regs):
    code = bytes(raw) + bytes([0xC3])
    mem = {}
    m = poll.Machine(_Img(code), {}, mem)
    for idx, val in regs.items():
        m.reg[idx] = val & M64
    m.reg[4] = poll.STACK_TOP - 8
    for i, b in enumerate(poll.SENTINEL.to_bytes(8, "little")):
        mem[poll.STACK_TOP - 8 + i] = b
    assert m.run(0x1000) == "ret"
    return m


class Imul2Tests(unittest.TestCase):
    def test_decode_widths(self):
        va, mn, ops, nxt = fmt.Decoder(bytes([0x0F, 0xAF, 0xC3]) + PAD, 0x1000).decode(0)
        self.assertEqual((mn, ops, nxt - va), ("imul", [("r", 0, 4), ("r", 3, 4)], 3))
        va, mn, ops, nxt = fmt.Decoder(bytes([0x66, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000).decode(0)
        self.assertEqual((mn, ops, nxt - va), ("imul", [("r", 0, 2), ("r", 3, 2)], 4))
        va, mn, ops, nxt = fmt.Decoder(bytes([0x48, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000).decode(0)
        self.assertEqual((mn, ops, nxt - va), ("imul", [("r", 0, 8), ("r", 3, 8)], 4))
        ins = poll.decode(bytes([0x0F, 0xAF, 0xC3]) + PAD, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.a, ins.b, ins.length),
                         ("imul2", 4, ("r", 0), ("r", 3), 3))
        ins = poll.decode(bytes([0x66, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.length), ("imul2", 2, 4))
        ins = poll.decode(bytes([0x48, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000)
        self.assertEqual((ins.op, ins.size, ins.length), ("imul2", 8, 4))

    def test_execute_signed_and_overflow(self):
        # imul eax, ebx: -6 * 7 = -42, no overflow
        m = fmt_run([0x0F, 0xAF, 0xC3], {0: -6, 3: 7})
        self.assertEqual(m.regs[0], (-42) & 0xFFFFFFFF)
        self.assertEqual((m.cf, m.of), (False, False))
        m = poll_run([0x0F, 0xAF, 0xC3], {0: -6, 3: 7})
        self.assertEqual(m.reg[0], (-42) & 0xFFFFFFFF)
        self.assertFalse(m.flags & poll.CF)
        # imul eax, ebx: 0x40000000 * 4 overflows signed 32-bit
        m = fmt_run([0x0F, 0xAF, 0xC3], {0: 0x40000000, 3: 4})
        self.assertEqual(m.regs[0], 0)
        self.assertEqual((m.cf, m.of), (True, True))
        m = poll_run([0x0F, 0xAF, 0xC3], {0: 0x40000000, 3: 4})
        self.assertEqual(m.reg[0], 0)
        self.assertTrue(m.flags & poll.CF)
        # imul rax, rbx: -3 * -5 = 15 at 64-bit width
        m = fmt_run([0x48, 0x0F, 0xAF, 0xC3], {0: -3, 3: -5})
        self.assertEqual(m.regs[0], 15)
        m = poll_run([0x48, 0x0F, 0xAF, 0xC3], {0: -3, 3: -5})
        self.assertEqual(m.reg[0], 15)

    def test_bad_prefixes_refused(self):
        for pfx in (0xF0, 0xF2, 0xF3):
            with self.assertRaises(ValueError):
                fmt.Decoder(bytes([pfx, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000).decode(0)
            with self.assertRaises(ValueError):
                poll.decode(bytes([pfx, 0x0F, 0xAF, 0xC3]) + PAD, 0x1000)


if __name__ == "__main__":
    unittest.main()
