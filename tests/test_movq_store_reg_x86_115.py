import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, regs=None, xmm=None):
    machine = x86_115.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


RAX, R8 = 0, 8
LOW = 0x0123456789ABCDEF
FULL = 0xAABBCCDDEEFF0011 << 64 | LOW


class MovqStoreRegTests(unittest.TestCase):
    def test_decode_register_destination(self):
        # movq rax, xmm0 = 66 0f d6 c0: destination is a general
        # register, not xmm0.
        row = x86_115.decode(window([0x66, 0x0F, 0xD6, 0xC0]), 0)
        self.assertEqual((row.op, row.size, row.width), ("movq", 4, 8))
        self.assertEqual((row.a, row.b), (("r", RAX), ("x", 0)))
        # movq r8, xmm0 (REX.B) and movq rax, xmm8 (REX.R).
        row = x86_115.decode(window([0x66, 0x49, 0x0F, 0xD6, 0xC0]), 0)
        self.assertEqual((row.a, row.b), (("r", R8), ("x", 0)))
        row = x86_115.decode(window([0x66, 0x4C, 0x0F, 0xD6, 0xC0]), 0)
        self.assertEqual((row.a, row.b), (("r", RAX), ("x", 8)))

    def test_step_register_destination(self):
        machine = step([0x66, 0x0F, 0xD6, 0xC0],
                       regs={RAX: 0xDEADBEEFDEADBEEF}, xmm={0: FULL})
        self.assertEqual(machine.regs[RAX], LOW)
        self.assertEqual(machine.xmm[0], FULL)
        machine = step([0x66, 0x49, 0x0F, 0xD6, 0xC0], xmm={0: FULL})
        self.assertEqual(machine.regs[R8], LOW)
        machine = step([0x66, 0x4C, 0x0F, 0xD6, 0xC0], xmm={8: FULL})
        self.assertEqual(machine.regs[RAX], LOW)
        self.assertEqual(machine.xmm[8], FULL)

    def test_step_memory_destination_unchanged(self):
        # movq [rax], xmm0 = 66 0f d6 00 still stores the low qword.
        machine = step([0x66, 0x0F, 0xD6, 0x00],
                       regs={RAX: x86_115.HEAP_BASE}, xmm={0: FULL})
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 8), LOW)
        self.assertEqual(machine.xmm[0], FULL)


if __name__ == "__main__":
    unittest.main()
