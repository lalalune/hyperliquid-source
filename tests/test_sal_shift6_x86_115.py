import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(code):
    data = bytes(code) + b"\x90" * 16
    return x86_115.decode(lambda va, n: data[:n], 0x1000)


def run(code, rax=0, rcx=0):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RCX] = rcx
    row = decode(code)
    machine.step(row)
    return machine, row


class SalShift6Tests(unittest.TestCase):
    def test_sal_byte_by_one(self):
        # D0 F0 = sal al, 1 (group 2 /6)
        machine, row = run([0xD0, 0xF0], rax=0x1281)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]), ("shl", 0x1202))

    def test_sal_dword_by_immediate(self):
        # C1 F0 03 = sal eax, 3
        machine, row = run([0xC1, 0xF0, 0x03], rax=0x10000000)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]), ("shl", 0x80000000))

    def test_sal_dword_by_cl(self):
        # D3 F0 = sal eax, cl
        machine, row = run([0xD3, 0xF0], rax=0x40000001, rcx=2)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]), ("shl", 0x04))

    def test_sal_qword_by_one(self):
        # 48 D1 F0 = sal rax, 1
        machine, row = run([0x48, 0xD1, 0xF0], rax=0x4000000000000000)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]),
                         ("shl", 0x8000000000000000))

    def test_shl_slash4_still_decodes(self):
        # D1 E0 = shl eax, 1 (group 2 /4, control)
        machine, row = run([0xD1, 0xE0], rax=0x40000000)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]), ("shl", 0x80000000))


if __name__ == "__main__":
    unittest.main()
