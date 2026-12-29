"""LDMXCSR/STMXCSR in the shared x86 interpreter (#115).

``tools/x86_115.py`` decoded only the group-15 fences (0F AE mod=3
/5-/7); LDMXCSR m32 (0F AE /2) and STMXCSR m32 (0F AE /3) were
undecodable, so code that saves or sets the SSE rounding/exception
state could not be stepped. MXCSR starts at its power-on value 0x1F80;
writing a reserved bit (31:16) faults, as on hardware. Both forms are
memory-only.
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


def machine():
    result = x86_115.Machine(None)
    result.regs[x86_115.RBX] = x86_115.HEAP_BASE
    return result


class MxcsrTests(unittest.TestCase):
    def test_stmxcsr_stores_power_on_value(self):
        # 0f ae 1b: stmxcsr [rbx]
        state = machine()
        state.step(x86_115.decode(window([0x0F, 0xAE, 0x1B]), 0))
        self.assertEqual(state.memory.read(x86_115.HEAP_BASE, 4), 0x1F80)

    def test_ldmxcsr_then_stmxcsr_round_trips(self):
        # 0f ae 13: ldmxcsr [rbx]; 0f ae 1b: stmxcsr [rbx]
        state = machine()
        state.memory.write(x86_115.HEAP_BASE, 4, 0x7F80)  # FTZ + masks
        state.step(x86_115.decode(window([0x0F, 0xAE, 0x13]), 0))
        state.memory.write(x86_115.HEAP_BASE, 4, 0)
        state.step(x86_115.decode(window([0x0F, 0xAE, 0x1B]), 0))
        self.assertEqual(state.memory.read(x86_115.HEAP_BASE, 4), 0x7F80)

    def test_ldmxcsr_reserved_bits_fault(self):
        state = machine()
        state.memory.write(x86_115.HEAP_BASE, 4, 0x00011F80)
        with self.assertRaises(x86_115.Halt):
            state.step(x86_115.decode(window([0x0F, 0xAE, 0x13]), 0))

    def test_register_form_rejected(self):
        # 0f ae d3: mod=3 /2 is not LDMXCSR.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xAE, 0xD3]), 0)


if __name__ == "__main__":
    unittest.main()
