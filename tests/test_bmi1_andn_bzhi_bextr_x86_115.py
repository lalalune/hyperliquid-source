import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, regs):
    machine = x86_115.Machine(None)
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


RAX, RCX, RDX, RBX = 0, 1, 2, 3


class Bmi1Tests(unittest.TestCase):
    def test_decode_forms(self):
        # andn eax, ebx, ecx / bzhi rax, [rbx], rcx / bextr eax, ebx, ecx
        cases = (([0xC4, 0xE2, 0x60, 0xF2, 0xC1], "andn", 5, 4),
                 ([0xC4, 0xE2, 0xF0, 0xF5, 0x03], "bzhi", 5, 8),
                 ([0xC4, 0xE2, 0x70, 0xF7, 0xC3], "bextr", 5, 4))
        for raw, op, size, width in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width), (op, size, width))
        # L=1 and pp!=0 forms stay refused.
        for raw in ([0xC4, 0xE2, 0x64, 0xF2, 0xC1], [0xC4, 0xE2, 0x61, 0xF2, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_andn(self):
        machine = step([0xC4, 0xE2, 0x60, 0xF2, 0xC1], {RBX: 0xFF, RCX: 0x0F})
        self.assertEqual(machine.regs[RAX], 0)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf or machine.of)
        machine = step([0xC4, 0xE2, 0x60, 0xF2, 0xC1], {RBX: 0xFF, RCX: 0xFF00})
        self.assertEqual(machine.regs[RAX], 0xFF00)

    def test_bzhi(self):
        # bzhi rax, rbx, rcx: c4 e2 f0 f5 c3
        raw = [0xC4, 0xE2, 0xF0, 0xF5, 0xC3]
        machine = step(raw, {RBX: (1 << 64) - 1, RCX: 8})
        self.assertEqual((machine.regs[RAX], machine.cf), (0xFF, False))
        machine = step(raw, {RBX: (1 << 64) - 1, RCX: 64})
        self.assertEqual((machine.regs[RAX], machine.cf), ((1 << 64) - 1, True))
        machine = step(raw, {RBX: (1 << 64) - 1, RCX: 0})
        self.assertEqual((machine.regs[RAX], machine.cf, machine.zf), (0, False, True))

    def test_bextr(self):
        machine = step([0xC4, 0xE2, 0x70, 0xF7, 0xC3], {RBX: 0x12345678, RCX: 0x0804})
        self.assertEqual(machine.regs[RAX], 0x67)
        machine = step([0xC4, 0xE2, 0x70, 0xF7, 0xC3], {RBX: 0x12345678, RCX: 0x0004})
        self.assertEqual(machine.regs[RAX], 0)
        machine = step([0xC4, 0xE2, 0x70, 0xF7, 0xC3], {RBX: 0x12345678, RCX: 0x0820})
        self.assertEqual(machine.regs[RAX], 0)


if __name__ == "__main__":
    unittest.main()
