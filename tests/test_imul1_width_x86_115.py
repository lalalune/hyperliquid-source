import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(code):
    data = bytes(code) + b"\x90" * 16
    return x86_115.decode(lambda va, n: data[:n], 0x1000)


def run(code, rax, rbx, rdx):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RBX] = rbx
    machine.regs[x86_115.RDX] = rdx
    machine.step(decode(code))
    return machine


class Imul1WidthTests(unittest.TestCase):
    def test_byte_imul_writes_ax_and_leaves_rdx(self):
        # F6 EB = imul bl; AL=-2, BL=3 -> AX=-6, CF=OF=0.
        machine = run([0xF6, 0xEB], 0x12FE, 3, 0x99)
        self.assertEqual(machine.regs[x86_115.RAX], 0xFFFA)
        self.assertEqual(machine.regs[x86_115.RDX], 0x99)
        self.assertEqual((machine.cf, machine.of), (False, False))
        # AL=100, BL=100 -> AX=10000 does not fit in AL, CF=OF=1.
        machine = run([0xF6, 0xEB], 0x1264, 100, 0x99)
        self.assertEqual(machine.regs[x86_115.RAX], 10000)
        self.assertEqual(machine.regs[x86_115.RDX], 0x99)
        self.assertEqual((machine.cf, machine.of), (True, True))

    def test_word_imul_writes_dx_ax_preserving_upper_bits(self):
        # 66 F7 EB = imul bx; AX=-2, BX=3 -> DX:AX=-6.
        machine = run([0x66, 0xF7, 0xEB], 0xDEADBEEF0000FFFE, 3,
                      0x1111111100000000)
        self.assertEqual(machine.regs[x86_115.RAX], 0xDEADBEEF0000FFFA)
        self.assertEqual(machine.regs[x86_115.RDX], 0x111111110000FFFF)
        self.assertEqual((machine.cf, machine.of), (False, False))

    def test_dword_imul_writes_edx_eax_zero_extending(self):
        # F7 EB = imul ebx; EAX=0x40000000, EBX=4 -> EDX:EAX=1:0.
        machine = run([0xF7, 0xEB], 0xFFFFFFFF40000000, 4, 0x99)
        self.assertEqual(machine.regs[x86_115.RAX], 0)
        self.assertEqual(machine.regs[x86_115.RDX], 1)
        self.assertEqual((machine.cf, machine.of), (True, True))

    def test_qword_imul_unchanged(self):
        # 48 F7 EB = imul rbx.
        machine = run([0x48, 0xF7, 0xEB], 1 << 62, 4, 0x99)
        self.assertEqual(machine.regs[x86_115.RAX], 0)
        self.assertEqual(machine.regs[x86_115.RDX], 1)
        self.assertEqual((machine.cf, machine.of), (True, True))


if __name__ == "__main__":
    unittest.main()
