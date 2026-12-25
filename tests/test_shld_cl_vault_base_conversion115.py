import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_base_conversion115 as target  # noqa: E402


def decode(data):
    code = bytes(data) + b"\x90" * 16
    return target.decode(lambda va, n: code[va:va + n], 0)


def run(row, regs):
    m = target.Machine.__new__(target.Machine)
    m.regs = [0] * 16
    for reg, value in regs.items():
        m.regs[reg] = value
    m.cf = m.of = m.zf = m.sf = m.pf = False
    m.step(row)
    return m


class ShldClTests(unittest.TestCase):
    def test_decode_shld_by_cl_64(self):
        # 48 0f a5 d0 = shld rax, rdx, cl
        row = decode([0x48, 0x0F, 0xA5, 0xD0])
        self.assertEqual(row.op, "shldc")
        self.assertEqual(row.a, ("r", target.RAX))
        self.assertEqual(row.b, ("r", target.RDX))
        self.assertEqual(row.width, 8)
        self.assertEqual(row.size, 4)

    def test_execute_shld_by_cl_64(self):
        row = decode([0x48, 0x0F, 0xA5, 0xD0])
        m = run(row, {target.RAX: 0x8000000000000000,
                      target.RDX: 0xFFFFFFFFFFFFFFFF,
                      target.RCX: 1})
        self.assertEqual(m.regs[target.RAX], 1)
        self.assertTrue(m.cf)
        self.assertFalse(m.zf)

    def test_execute_shld_by_cl_32(self):
        # 0f a5 d0 = shld eax, edx, cl ; count 4
        row = decode([0x0F, 0xA5, 0xD0])
        self.assertEqual(row.width, 4)
        m = run(row, {target.RAX: 0xFFFFFFFF80000000,
                      target.RDX: 0xFFFFFFFF,
                      target.RCX: 4})
        self.assertEqual(m.regs[target.RAX], 0xF)
        self.assertFalse(m.cf)

    def test_shld_by_cl_masked_zero_count(self):
        row = decode([0x48, 0x0F, 0xA5, 0xD0])
        m = run(row, {target.RAX: 0x1234, target.RDX: 0x5678,
                      target.RCX: 64})
        self.assertEqual(m.regs[target.RAX], 0x1234)
        self.assertFalse(m.cf)


if __name__ == "__main__":
    unittest.main()
