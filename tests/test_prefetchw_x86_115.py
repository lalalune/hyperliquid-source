"""PREFETCHW in the shared x86 interpreter (#115).

``tools/x86_115.py`` decoded the 0F 18 prefetch hints but not
PREFETCHW m8 (0F 0D /1), the write-intent prefetch compilers emit
before a store, so it was undecodable. Like the other hints it changes
no interpreter state and never dereferences its address. It is
memory-only; other 0F 0D group encodings stay undecodable.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class PrefetchwTests(unittest.TestCase):
    def test_prefetchw_steps_without_state_change(self):
        # 0f 0d 0b: prefetchw [rbx]
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
        machine.xmm[0] = 0x1234
        machine.step(x86_115.decode(window([0x0F, 0x0D, 0x0B]), 0))
        self.assertEqual(machine.xmm[0], 0x1234)
        self.assertEqual(machine.regs[x86_115.RBX], x86_115.HEAP_BASE)

    def test_register_operand_rejected(self):
        # 0f 0d cb: the register form is #UD.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x0D, 0xCB]), 0)

    def test_other_group_encoding_rejected(self):
        # 0f 0d 03: /0 is not PREFETCHW.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x0D, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
