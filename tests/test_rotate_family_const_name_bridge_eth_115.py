import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import const_name_flow_115  # noqa: E402

TOOLS = (const_name_flow_115, bridge_eth_event_wire_115)


class _Image:
    def relative(self):
        return {}


def run(tool, code, rax=0, rcx=0, cf=False):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RCX] = rcx
    machine.cf = cf
    machine.sf = machine.zf = True
    machine.pf = False
    machine.step(insn)
    return machine


class RotateFamilyTests(unittest.TestCase):
    def test_rol_ror_by_one(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 d1 c0 rol rax,1 ; 48 d1 c8 ror rax,1
                m = run(tool, [0x48, 0xD1, 0xC0], 0x8000000000000001)
                self.assertEqual(m.regs[tool.RAX], 0x03)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                m = run(tool, [0x48, 0xD1, 0xC8], 0x01)
                self.assertEqual(m.regs[tool.RAX], 0x8000000000000000)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # Rotates do not touch SF/ZF/PF.
                self.assertTrue(m.sf)
                self.assertTrue(m.zf)
                self.assertFalse(m.pf)

    def test_rcl_rcr_through_carry(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 d1 d0 rcl rax,1 ; 48 d1 d8 rcr rax,1
                m = run(tool, [0x48, 0xD1, 0xD0], 0x8000000000000000, cf=False)
                self.assertEqual(m.regs[tool.RAX], 0)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                m = run(tool, [0x48, 0xD1, 0xD0], 0, cf=True)
                self.assertEqual(m.regs[tool.RAX], 1)
                self.assertFalse(m.cf)
                m = run(tool, [0x48, 0xD1, 0xD8], 1, cf=False)
                self.assertEqual(m.regs[tool.RAX], 0)
                self.assertTrue(m.cf)
                self.assertFalse(m.of)
                m = run(tool, [0x48, 0xD1, 0xD8], 0, cf=True)
                self.assertEqual(m.regs[tool.RAX], 0x8000000000000000)
                self.assertFalse(m.cf)
                self.assertTrue(m.of)
                # c0 d0 09 rcl al,9 is a full 9-bit cycle: value and CF return.
                m = run(tool, [0xC0, 0xD0, 0x09], 0x55, cf=True)
                self.assertEqual(m.regs[tool.RAX] & 0xFF, 0x55)
                self.assertTrue(m.cf)

    def test_count_masking_and_byte_cl_form(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # c1 c8 21 ror eax,33 masks the count to 1 at 32-bit width.
                m = run(tool, [0xC1, 0xC8, 0x21], 0xFFFFFFFF00000001)
                self.assertEqual(m.regs[tool.RAX], 0x80000000)
                self.assertTrue(m.cf)
                # d2 c0 rol al,cl with cl=9 rotates the byte by 1, upper bits kept.
                m = run(tool, [0xD2, 0xC0], 0x123456789ABCDE81, rcx=9)
                self.assertEqual(m.regs[tool.RAX], 0x123456789ABCDE03)
                self.assertTrue(m.cf)
                # d2 d8 rcr al,cl with cl=1 and CF set.
                m = run(tool, [0xD2, 0xD8], 0x00, rcx=1, cf=True)
                self.assertEqual(m.regs[tool.RAX] & 0xFF, 0x80)
                self.assertFalse(m.cf)
                # c1 c8 00 ror eax,0 leaves value and flags alone.
                m = run(tool, [0xC1, 0xC8, 0x00], 0x01, cf=True)
                m.of = True
                self.assertEqual(m.regs[tool.RAX], 0x01)
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
