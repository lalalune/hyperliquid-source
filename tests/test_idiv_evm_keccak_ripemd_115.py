import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_keccak_ripemd_115 as evm  # noqa: E402


def run(data, rax, rcx, rdx=0):
    machine = evm.Machine(None)
    machine.regs[evm.RAX] = rax
    machine.regs[evm.RCX] = rcx
    machine.regs[evm.RDX] = rdx
    machine.step(evm.decode(lambda va, n: (data + bytes(16))[:n], 0x1000))
    return machine


class IdivTests(unittest.TestCase):
    """Group-3 F6/F7 /7 IDIV was refused as an unsupported
    opcode in this interpreter (DIV /6 was handled, and the
    sibling interpreters sharing this skeleton execute IDIV)."""

    def test_idiv64_truncates_toward_zero(self):
        m = run(bytes([0x48, 0xF7, 0xF9]), (-7) & ((1 << 64) - 1), 2,
                (1 << 64) - 1)
        self.assertEqual(m.regs[evm.RAX], (-3) & ((1 << 64) - 1))
        self.assertEqual(m.regs[evm.RDX], (1 << 64) - 1)

    def test_idiv8(self):
        m = run(bytes([0xF6, 0xF9]), 0x1122334455660000 | ((-7) & 0xFFFF),
                2, 0xAABBCCDD11223344)
        self.assertEqual(m.regs[evm.RAX] & 0xFF, (-3) & 0xFF)
        self.assertEqual((m.regs[evm.RAX] >> 8) & 0xFF, (-1) & 0xFF)
        self.assertEqual(m.regs[evm.RAX] >> 16, 0x112233445566)
        self.assertEqual(m.regs[evm.RDX], 0xAABBCCDD11223344)

    def test_div_still_decodes(self):
        m = run(bytes([0x48, 0xF7, 0xF1]), 7, 2)
        self.assertEqual(m.regs[evm.RAX], 3)
        self.assertEqual(m.regs[evm.RDX], 1)


if __name__ == "__main__":
    unittest.main()
