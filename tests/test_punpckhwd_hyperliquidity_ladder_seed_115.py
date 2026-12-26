import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hyperliquidity_ladder_115 as ladder  # noqa: E402
import hyperliquidity_seed_115 as seed  # noqa: E402

DEST = bytes(range(0x00, 0x10))
SRC = bytes(range(0xA0, 0xB0))
# PUNPCKHWD interleaves the high four words, dest word first.
WANT = bytes([0x08,0x09,0xA8,0xA9,0x0A,0x0B,0xAA,0xAB,0x0C,0x0D,0xAC,0xAD,0x0E,0x0F,0xAE,0xAF])


def run(module, prefixes, modrm, rexr=0, setup=None):
    """Drive module.Machine.two_byte for one 0F 69 form."""
    data = bytearray(64)
    data[:len(prefixes)] = prefixes
    data[len(prefixes)] = modrm
    image = types.SimpleNamespace(data=bytes(data))
    m = module.Machine.__new__(module.Machine)
    module.cpu.Machine.__init__(m, image)
    m.xmm[1] = DEST
    m.xmm[2] = SRC
    m.xmm[9] = DEST
    m.flags = [True, False, True, False, True]
    if setup:
        setup(m)
    rep = [p for p in prefixes if p in (0xF2, 0xF3)]
    insn = types.SimpleNamespace(modrm=len(prefixes), rex=0, rep=rep[-1] if rep else 0,
                                 wide16=0x66 in prefixes, va=0x1000, size=4, off=0)
    m.two_byte(insn, (0x0F, 0x69), 64, rexr, 0x1000)
    return m


class PunpckhwdTests(unittest.TestCase):
    def both(self, prefixes, modrm, check, **kw):
        for module in (ladder, seed):
            with self.subTest(module=module.__name__):
                check(run(module, prefixes, modrm, **kw))

    def test_register_high_words_and_flags(self):
        def check(m):
            self.assertEqual(m.xmm[1], WANT)
            self.assertEqual(m.flags, [True, False, True, False, True])
        self.both([0x66], 0xCA, check)  # punpckhwd xmm1, xmm2

    def test_self_operand(self):
        self.both([0x66], 0xC9, lambda m: self.assertEqual(
            m.xmm[1], bytes([0x08,0x09]*2+[0x0A,0x0B]*2+[0x0C,0x0D]*2+[0x0E,0x0F]*2)))

    def test_rex_r_dest(self):
        self.both([0x66], 0xCA, lambda m: self.assertEqual(m.xmm[9], WANT), rexr=8)

    def test_aligned_memory_source(self):
        def setup(m):
            m.set_reg(0, 0x2000)
            for i, b in enumerate(SRC):
                m.store(0x2000 + i, 1, b)
        self.both([0x66], 0x08, lambda m: self.assertEqual(m.xmm[1], WANT), setup=setup)

    def test_unaligned_memory_source_faults(self):
        def setup(m):
            m.set_reg(0, 0x2001)
            for i, b in enumerate(SRC):
                m.store(0x2001 + i, 1, b)
        for module in (ladder, seed):
            with self.assertRaises(module.cpu.ToolError):
                run(module, [0x66], 0x08, setup=setup)

    def test_unknown_source_stays_unknown(self):
        self.both([0x66], 0xCA, lambda m: self.assertIsNone(m.xmm[1]),
                  setup=lambda m: m.xmm.__setitem__(2, None))

    def test_non_66_forms_refused(self):
        for prefixes in ([], [0xF2, 0x66], [0x66, 0xF3], [0xF0, 0x66], [0x67, 0x66]):
            for module in (ladder, seed):
                with self.subTest(prefixes=prefixes, module=module.__name__):
                    with self.assertRaises(module.cpu.ToolError):
                        run(module, prefixes, 0xCA)


if __name__ == "__main__":
    unittest.main()
