#!/usr/bin/env python3
"""PANDN (66 0F DF) in the abci-state-save-timed and bootstrap-range
x86 interpreters (node #115): dst = ~dst & src over all 128 bits."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import abci_state_save_timed_115 as ab  # noqa: E402
import bootstrap_range_115 as bs  # noqa: E402
import decimal_scaled_u64 as cpu  # noqa: E402

CODE = 0x100000
DST = bytes(range(16))
SRC = bytes([0xFF, 0x0F, 0xF0, 0xAA] * 4)
WANT = bytes(~d & s for d, s in zip(DST, SRC))


def image(code):
    im = cpu.Image.__new__(cpu.Image)
    im.data = code + bytes(64)
    im.text_va, im.text_off, im.text_size = CODE, 0, len(im.data)
    im.rodata, im.cache = (0, 0, 0), {}
    im.slots = {ab.SLOTS[n]: 0x500000 + i
                for i, n in enumerate(ab.USED_SLOTS[ab.FULL])}
    return im


def run(mod, code, xmm=None, regs=None, mem=None):
    im = image(code)
    m = ab.Machine(im, {}, ab.FULL) if mod is ab else bs.Machine(im)
    m.pc = CODE
    m.flags = [True, False, True, False, True]
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.set_reg(r, v)
    for at, blob in (mem or {}).items():
        for i, b in enumerate(blob):
            m.mem[at + i] = b
    m.step()
    return m


class PandnTest(unittest.TestCase):
    def test_register_and_flags(self):
        for mod in (ab, bs):
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("660fdfca"), xmm={1: DST, 2: SRC})
                self.assertEqual(m.xmm[1], WANT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.pc, CODE + 4)
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_self_is_zero(self):
        for mod in (ab, bs):
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("660fdfc9"), xmm={1: DST})
                self.assertEqual(m.xmm[1], bytes(16))

    def test_rex_r_b(self):
        # 66 45 0f df ca: pandn xmm9, xmm10
        for mod in (ab, bs):
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("66450fdfca"), xmm={9: DST, 10: SRC})
                self.assertEqual(m.xmm[9], WANT)
                self.assertEqual(m.pc, CODE + 5)

    def test_memory_source(self):
        # aligned m128 at [rax] in both tools (bootstrap: LOW window)
        m = run(ab, bytes.fromhex("660fdf08"), xmm={1: DST},
                regs={cpu.RAX: cpu.INPUT}, mem={cpu.INPUT: SRC})
        self.assertEqual(m.xmm[1], WANT)
        m = run(bs, bytes.fromhex("660fdf08"), xmm={1: DST},
                regs={cpu.RAX: bs.LOW}, mem={bs.LOW: SRC})
        self.assertEqual(m.xmm[1], WANT)

    def test_unaligned_memory_refused(self):
        # legacy SSE pandn xmm, m128 requires 16-byte alignment (#GP)
        at = cpu.INPUT + 1
        with self.assertRaises(cpu.ToolError):
            run(ab, bytes.fromhex("660fdf08"), xmm={1: DST},
                regs={cpu.RAX: at}, mem={at: SRC})
        with self.assertRaises(ValueError):
            run(bs, bytes.fromhex("660fdf08"), xmm={1: DST},
                regs={cpu.RAX: bs.LOW + 1}, mem={bs.LOW + 1: SRC})

    def test_rip_relative_and_sib(self):
        disp = bs.LOW - (CODE + 8)
        code = bytes.fromhex("660fdf0d") + struct.pack("<i", disp)
        for mod in (ab, bs):
            with self.subTest(mod=mod.__name__):
                m = run(mod, code, xmm={1: DST}, mem={bs.LOW: SRC})
                self.assertEqual(m.xmm[1], WANT)
        at = cpu.INPUT + 0x40
        m = run(ab, bytes.fromhex("660fdf0c08"), xmm={1: DST},
                regs={cpu.RAX: at, cpu.RCX: 0x20}, mem={at + 0x20: SRC})
        self.assertEqual(m.xmm[1], WANT)

    def test_unknown_stays_unknown(self):
        for mod in (ab, bs):
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("660fdfca"), xmm={1: DST})
                self.assertIsNone(m.xmm[1])
                m = run(mod, bytes.fromhex("660fdfca"), xmm={2: SRC})
                self.assertIsNone(m.xmm[1])

    def test_non_66_forms_refused(self):
        # bare 0F DF is MMX pandn; F2/F3 forms are #UD
        for mod in (ab, bs):
            for code in ("0fdfca", "f20fdfca", "f3660fdfca", "66f20fdfca"):
                with self.subTest(mod=mod.__name__, code=code):
                    with self.assertRaises(cpu.ToolError):
                        run(mod, bytes.fromhex(code), xmm={1: DST, 2: SRC})


if __name__ == "__main__":
    unittest.main()
