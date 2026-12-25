import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115)


def run(tool, code, rbx=0, rcx=0, cf=False):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RCX] = rcx
    machine.cf = cf
    machine.step(row)
    return machine


class RotateTests(unittest.TestCase):
    def test_rol_ebx_one(self):
        # D1 C3: rol ebx, 1
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1c3", rbx=0x80000001)
                self.assertEqual(m.regs[tool.RBX], 0x00000003)
                self.assertTrue(m.cf)

    def test_ror_ebx_one(self):
        # D1 CB: ror ebx, 1
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1cb", rbx=0x00000003)
                self.assertEqual(m.regs[tool.RBX], 0x80000001)
                self.assertTrue(m.cf)

    def test_rcl_ebx_one_through_carry(self):
        # D1 D3: rcl ebx, 1 with CF set brings carry into bit 0.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1d3", rbx=0x80000000, cf=True)
                self.assertEqual(m.regs[tool.RBX], 0x00000001)
                self.assertTrue(m.cf)

    def test_rcr_ebx_one_through_carry(self):
        # D1 DB: rcr ebx, 1 with CF set brings carry into bit 31.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1db", rbx=0x00000001, cf=True)
                self.assertEqual(m.regs[tool.RBX], 0x80000000)
                self.assertTrue(m.cf)

    def test_rol_ebx_cl_and_imm8(self):
        # D3 C3: rol ebx, cl ; C1 C3 05: rol ebx, 5
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "d3c3", rbx=0x12345678, rcx=8).regs[tool.RBX], 0x34567812)
                self.assertEqual(run(tool, "c1c305", rbx=0x80000000).regs[tool.RBX], 0x00000010)

    def test_rol_bl_one_byte_only(self):
        # D0 C3: rol bl, 1 leaves the rest of RBX alone.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d0c3", rbx=0x123481)
                self.assertEqual(m.regs[tool.RBX], 0x123403)
                self.assertTrue(m.cf)

    def test_rotate_count_masked_and_zero_keeps_cf(self):
        # CL=32 masks to 0 for a dword rotate: value and CF unchanged.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d3c3", rbx=0x12345678, rcx=32, cf=True)
                self.assertEqual(m.regs[tool.RBX], 0x12345678)
                self.assertTrue(m.cf)

    def test_shl_sibling_unchanged(self):
        # D1 E3: shl ebx, 1 still shifts, not rotates.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1e3", rbx=0x80000001)
                self.assertEqual(m.regs[tool.RBX], 0x00000002)
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
