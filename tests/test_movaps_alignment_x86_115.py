"""Aligned packed moves fault on an unaligned m128 operand (#115).

The shared decoder folded every 0F 10/11/28/29/6F/7F form into one
``movx`` step, so MOVAPS/MOVAPD (0F 28/29) and MOVDQA (66 0F 6F/7F)
silently loaded and stored through unaligned addresses that fault
(#GP) on the target, and the plain 0F 6F/7F MMX MOVQ forms were
stepped as 128-bit XMM moves. MOVUPS/MOVUPD (0F 10/11) and MOVDQU
(F3 0F 6F/7F) keep their unaligned behaviour, and register forms of
the aligned moves never touch memory.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

VALUE = int.from_bytes(bytes(range(16)), "little")


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def machine(address):
    m = x86_115.Machine(None)
    m.regs[x86_115.RAX] = address
    m.xmm[0] = VALUE
    m.memory.put_bytes(x86_115.HEAP_BASE, bytes(range(32)))
    return m


class AlignedMoveTests(unittest.TestCase):
    def test_unaligned_aligned_loads_and_stores_fault(self):
        # movaps/movapd/movdqa xmm0, [rax] and the store forms, rax odd.
        for raw in ([0x0F, 0x28, 0x00], [0x66, 0x0F, 0x28, 0x00],
                    [0x66, 0x0F, 0x6F, 0x00], [0x0F, 0x29, 0x00],
                    [0x66, 0x0F, 0x29, 0x00], [0x66, 0x0F, 0x7F, 0x00]):
            with self.subTest(raw=bytes(raw).hex()):
                m = machine(x86_115.HEAP_BASE + 1)
                with self.assertRaises(x86_115.Halt):
                    m.step(x86_115.decode(window(raw), 0))

    def test_aligned_and_unaligned_forms_still_move(self):
        for raw in ([0x0F, 0x28, 0x00], [0x66, 0x0F, 0x6F, 0x00]):
            m = machine(x86_115.HEAP_BASE)
            m.xmm[0] = 0
            m.step(x86_115.decode(window(raw), 0))
            self.assertEqual(m.xmm[0], VALUE)
        # movups/movupd/movdqu loads and stores accept the odd address.
        for raw in ([0x0F, 0x10, 0x00], [0x66, 0x0F, 0x10, 0x00],
                    [0xF3, 0x0F, 0x6F, 0x00]):
            m = machine(x86_115.HEAP_BASE + 1)
            m.xmm[0] = 0
            m.step(x86_115.decode(window(raw), 0))
            self.assertEqual(
                m.xmm[0],
                int.from_bytes(bytes(range(1, 17)), "little"))
        for raw in ([0x0F, 0x11, 0x00], [0xF3, 0x0F, 0x7F, 0x00]):
            m = machine(x86_115.HEAP_BASE + 1)
            m.step(x86_115.decode(window(raw), 0))
            self.assertEqual(
                m.memory.bytes_at(x86_115.HEAP_BASE + 1, 16),
                bytes(range(16)))

    def test_register_form_and_plain_mmx(self):
        # movaps xmm0, xmm1 never dereferences, so no alignment fault.
        m = machine(x86_115.HEAP_BASE + 1)
        m.xmm[0] = 0
        m.xmm[1] = VALUE
        m.step(x86_115.decode(window([0x0F, 0x28, 0xC1]), 0))
        self.assertEqual(m.xmm[0], VALUE)
        # Plain 0F 6F/7F is MMX MOVQ, not an XMM move: refuse it.
        for raw in ([0x0F, 0x6F, 0x00], [0x0F, 0x7F, 0x00],
                    [0xF2, 0x0F, 0x6F, 0x00], [0xF3, 0x0F, 0x28, 0x00]):
            with self.subTest(raw=bytes(raw).hex()):
                with self.assertRaises(x86_115.EvidenceError):
                    x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
