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


class Bmi2Tests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (([0xC4, 0xE2, 0x72, 0xF7, 0xC3], "sarx", 5),
                 ([0xC4, 0xE2, 0xF1, 0xF7, 0xC3], "shlx", 5),
                 ([0xC4, 0xE2, 0x73, 0xF7, 0x03], "shrx", 5),
                 ([0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x05], "rorx", 6),
                 ([0xC4, 0xE2, 0x63, 0xF6, 0xC1], "mulx", 5))
        for raw, op, size in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (op, size))
        # RORX with a non-1111b VEX.vvvv stays refused.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xC4, 0xE3, 0x73, 0xF0, 0xC3, 0x05]), 0)

    def test_shifts_mask_count_and_keep_flags(self):
        machine = step([0xC4, 0xE2, 0x72, 0xF7, 0xC3], {RBX: 0x80000000, RCX: 36})
        self.assertEqual(machine.regs[RAX], 0xF8000000)
        machine = step([0xC4, 0xE2, 0xF1, 0xF7, 0xC3], {RBX: 1, RCX: 65})
        self.assertEqual(machine.regs[RAX], 2)
        machine = step([0xC4, 0xE2, 0x73, 0xF7, 0xC3], {RBX: 0x80000000, RCX: 4})
        self.assertEqual(machine.regs[RAX], 0x08000000)
        self.assertFalse(machine.cf or machine.zf or machine.sf or machine.of)

    def test_rorx(self):
        machine = step([0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x05], {RBX: 0x21})
        self.assertEqual(machine.regs[RAX], 0x08000001)
        machine = step([0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x20], {RBX: 0x21})
        self.assertEqual(machine.regs[RAX], 0x21)

    def test_mulx(self):
        # mulx eax, ebx, ecx with implicit edx: high eax, low ebx.
        machine = step([0xC4, 0xE2, 0x63, 0xF6, 0xC1],
                       {RDX: 0x10000000, RCX: 0x10})
        self.assertEqual((machine.regs[RAX], machine.regs[RBX]), (1, 0))
        self.assertFalse(machine.cf or machine.zf or machine.sf or machine.of)


if __name__ == "__main__":
    unittest.main()
