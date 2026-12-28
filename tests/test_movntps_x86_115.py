"""MOVNTPS/MOVNTPD in the shared x86 interpreter (#115).

``tools/x86_115.py`` decoded the non-temporal integer store MOVNTI
(0F C3) but not the vector forms MOVNTPS (0F 2B) and MOVNTPD
(66 0F 2B), so a streaming vector store was undecodable. The
non-temporal hint changes no interpreter state: the full 128 bits
land in memory and flags are untouched. Both forms are memory-only.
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


def step(raw, value):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
    machine.xmm[0] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class MovntpsTests(unittest.TestCase):
    def test_movntps_stores_full_vector(self):
        # 0f 2b 03: movntps [rbx], xmm0
        value = 0x22222222222222221111111111111111
        machine = step([0x0F, 0x2B, 0x03], value)
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 16), value)

    def test_movntpd_stores_full_vector(self):
        # 66 0f 2b 03: movntpd [rbx], xmm0
        value = 0xFEDCBA98765432100123456789ABCDEF
        machine = step([0x66, 0x0F, 0x2B, 0x03], value)
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 16), value)

    def test_movntps_register_operand_rejected(self):
        # 0f 2b c3: the register-destination form is #UD.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x2B, 0xC3]), 0)


if __name__ == "__main__":
    unittest.main()
