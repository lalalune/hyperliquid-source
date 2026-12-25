import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class CwdCdqCqoTests(unittest.TestCase):
    def step(self, raw, rax, rdx=0x9999999999999999):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = rax
        machine.regs[x86_115.RDX] = rdx
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_decode_names_and_sizes(self):
        for raw, op, size in (([0x66, 0x99], "cwd", 2),
                              ([0x99], "cdq", 1),
                              ([0x48, 0x99], "cqo", 2)):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (op, size))

    def test_cwd_sign_extends_ax_into_dx_preserving_upper_rdx(self):
        machine = self.step([0x66, 0x99], 0x1122334455667780)
        self.assertEqual(machine.regs[x86_115.RDX], 0x9999999999990000)
        machine = self.step([0x66, 0x99], 0x112233445566FF80)
        self.assertEqual(machine.regs[x86_115.RDX], 0x999999999999FFFF)
        self.assertEqual(machine.regs[x86_115.RAX], 0x112233445566FF80)

    def test_cdq_sign_extends_eax_into_edx_zeroing_upper_rdx(self):
        machine = self.step([0x99], 0x112233447FFFFFFF)
        self.assertEqual(machine.regs[x86_115.RDX], 0)
        machine = self.step([0x99], 0x1122334480000000)
        self.assertEqual(machine.regs[x86_115.RDX], 0xFFFFFFFF)
        self.assertEqual(machine.regs[x86_115.RAX], 0x1122334480000000)

    def test_cqo_sign_extends_rax_into_rdx(self):
        machine = self.step([0x48, 0x99], 0x7FFFFFFFFFFFFFFF)
        self.assertEqual(machine.regs[x86_115.RDX], 0)
        machine = self.step([0x48, 0x99], 0x8000000000000000)
        self.assertEqual(machine.regs[x86_115.RDX], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(machine.regs[x86_115.RAX], 0x8000000000000000)


if __name__ == "__main__":
    unittest.main()
