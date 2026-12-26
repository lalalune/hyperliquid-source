import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_stack_memory_opcodes_115 as stack  # noqa: E402

TOOLS = (("arith", arith, arith.XMachine), ("stack", stack, stack.Machine))


def lanes(values):
    return sum(v << (16 * i) for i, v in enumerate(values))


def unpack(value):
    return tuple((value >> (16 * i)) & 0xFFFF for i in range(8))


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + bytes(16))[:size]


def run(cls, code, dst=0, src=1):
    m = cls(Image(code))
    m.xmm[dst] = lanes((1, 2, 3, 4, 5, 6, 7, 8))
    m.xmm[src] = lanes((1, 9, 3, 9, 5, 9, 7, 9))
    m.cf = m.zf = True
    nxt = m.step(0x1000)
    return m, nxt


class PcmpeqwTests(unittest.TestCase):
    """PCMPEQW (66 0F 75) in both EVM evaluators (#115).

    Both tools decode and execute the neighbouring PCMPEQB
    (66 0F 74) and PCMPEQD (66 0F 76) through the shared
    evaluator, but PCMPEQW between them raised
    ``unsupported opcode 0xf75`` in both.  Each 16-bit lane of
    the destination becomes 0xFFFF when it equals the source
    lane and 0 otherwise; flags are untouched.
    """

    def test_register_form_both_tools(self):
        for name, _mod, cls in TOOLS:
            with self.subTest(tool=name):
                m, nxt = run(cls, bytes.fromhex("660f75c1"))
                self.assertEqual(nxt, 0x1004)
                self.assertEqual(unpack(m.xmm[0]),
                                 (0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0))
                self.assertTrue(m.cf and m.zf)  # flags untouched

    def test_memory_form_and_misaligned_rejected(self):
        for name, _mod, cls in TOOLS:
            with self.subTest(tool=name):
                m = cls(Image(bytes.fromhex("660f7503")))  # pcmpeqw xmm0, [rbx]
                m.xmm[0] = lanes((1, 2, 3, 4, 5, 6, 7, 8))
                m.regs[3] = 0x20000
                m.add_region(0x20000, 0x100)
                m.store(0x20000, 16, lanes((1, 9, 3, 9, 5, 9, 7, 9)))
                self.assertEqual(m.step(0x1000), 0x1004)
                self.assertEqual(unpack(m.xmm[0]),
                                 (0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0))
                m.regs[3] = 0x20001
                m.cache.clear()
                with self.assertRaises(Exception):
                    m.step(0x1000)

    def test_self_compare_and_rex_r(self):
        for name, _mod, cls in TOOLS:
            with self.subTest(tool=name):
                m, _ = run(cls, bytes.fromhex("660f75c0"))  # xmm0, xmm0
                self.assertEqual(m.xmm[0], (1 << 128) - 1)
                m, nxt = run(cls, bytes.fromhex("66440f75c1"), dst=8)  # xmm8, xmm1
                self.assertEqual(nxt, 0x1005)
                self.assertEqual(unpack(m.xmm[8]),
                                 (0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0))

    def test_prefix_forms_rejected(self):
        # Plain 0F 75 is the MMX form; F2/F3 are #UD for PCMPEQW.
        for name, mod, _cls in TOOLS:
            for code in ("0f75c1", "f20f75c1", "f30f75c1", "f2660f75c1"):
                with self.subTest(tool=name, code=code):
                    with self.assertRaises(Exception):
                        mod.decode(bytes.fromhex(code) + bytes(8), 0x1000)

    def test_siblings_still_execute(self):
        for name, _mod, cls in TOOLS:
            with self.subTest(tool=name):
                m, _ = run(cls, bytes.fromhex("660f74c1"))  # pcmpeqb
                self.assertEqual(unpack(m.xmm[0]),
                                 (0xFFFF, 0xFF00, 0xFFFF, 0xFF00,
                                  0xFFFF, 0xFF00, 0xFFFF, 0xFF00))
                m, _ = run(cls, bytes.fromhex("660f76c1"))  # pcmpeqd
                self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
