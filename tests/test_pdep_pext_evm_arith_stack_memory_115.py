import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_stack_memory_opcodes_115 as stack  # noqa: E402

MODULES = (arith, stack)
VA = 0x1000
MEM = 0x2000_0000


def vex(pp, wide, dest, src, rm):
    """VEX.LZ.F2/F3.0F38.W0/W1 F5 /r register form (pp 3=PDEP, 2=PEXT)."""
    byte1 = 0xE2 & ~(0x80 if dest >= 8 else 0) & ~(0x20 if rm >= 8 else 0)
    byte2 = (wide << 7) | ((~src & 15) << 3) | pp
    return bytes((0xC4, byte1, byte2, 0xF5, 0xC0 | (dest & 7) << 3 | (rm & 7)))


def machine(module, code):
    module.base.decode = module.decode
    image = types.SimpleNamespace(
        code=lambda va, n: (code + b"\x90" * n)[:n])
    cls = getattr(module, "XMachine", None) or module.Machine
    return cls(image)


def run(module, code, regs):
    m = machine(module, code)
    for reg, value in regs.items():
        m.regs[reg] = value
    m.cf = m.zf = m.sf = m.pf = m.of = True
    nxt = m.step(VA)
    assert nxt == VA + len(code), (hex(nxt), len(code))
    assert (m.cf, m.zf, m.sf, m.pf, m.of) == (True,) * 5
    return m


class PdepPextTests(unittest.TestCase):
    """PDEP/PEXT (VEX.LZ.F2/F3.0F38 F5) in both EVM evaluators.

    Both tools decode and execute the neighbouring BSF (0F BC)
    through the shared base decoder, but the three-byte VEX form
    fell through as ``unsupported opcode 0xc4``.  PDEP deposits
    the low bits of the vvvv source into the mask (r/m) bit
    positions and PEXT extracts the source bits at the mask
    positions down to the low bits; flags are untouched and the
    32-bit form zero-extends the destination.
    """

    def test_pdep_r32_zero_extends(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pdep ebx, ecx, edx: src 0xb, mask 0xd4 -> 0x94
                m = run(module, vex(3, 0, 3, 1, 2),
                        {3: 0xFFFF_FFFF_FFFF_FFFF, 1: 0xB, 2: 0xD4})
                self.assertEqual(m.regs[3], 0x94)

    def test_pext_r32_is_inverse(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pext ebx, ecx, edx: src 0x94, mask 0xd4 -> 0xb
                m = run(module, vex(2, 0, 3, 1, 2),
                        {3: 0xFFFF_FFFF_FFFF_FFFF, 1: 0x94, 2: 0xD4})
                self.assertEqual(m.regs[3], 0xB)

    def test_pdep_pext_r64(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                mask = 0x8000_0000_0000_00F0
                m = run(module, vex(3, 1, 3, 1, 2),
                        {1: 0x1F, 2: mask})
                self.assertEqual(m.regs[3], 0x8000_0000_0000_00F0)
                m = run(module, vex(2, 1, 3, 1, 2),
                        {1: 0x8000_0000_0000_00A0, 2: mask})
                self.assertEqual(m.regs[3], 0x1A)

    def test_zero_and_full_masks(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for pp in (3, 2):
                    m = run(module, vex(pp, 0, 3, 1, 2),
                            {1: 0xFFFF_FFFF, 2: 0})
                    self.assertEqual(m.regs[3], 0)
                    m = run(module, vex(pp, 0, 3, 1, 2),
                            {1: 0x1234_5678, 2: 0xFFFF_FFFF})
                    self.assertEqual(m.regs[3], 0x1234_5678)

    def test_extended_registers(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pdep r11d, r9d, r10d
                m = run(module, vex(3, 0, 11, 9, 10),
                        {9: 0xB, 10: 0xD4})
                self.assertEqual(m.regs[11], 0x94)

    def test_memory_mask(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pdep ebx, ecx, [rdx]
                code = bytes.fromhex("c4e273f51a")
                m = machine(module, code)
                m.add_region(MEM, 0x100)
                m.store(MEM, 4, 0xD4)
                m.regs[1], m.regs[2] = 0xB, MEM
                self.assertEqual(m.step(VA), VA + len(code))
                self.assertEqual(m.regs[3], 0x94)

    def test_invalid_vex_forms_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                good = vex(3, 0, 3, 1, 2)
                bad = [
                    bytes((0xC4, 0xE2, 0x70, 0xF5, 0xDA)),  # pp=00
                    bytes((0xC4, 0xE2, 0x71, 0xF5, 0xDA)),  # pp=01 (66)
                    bytes((0xC4, 0xE2, 0x77, 0xF5, 0xDA)),  # L=1
                    bytes((0xC4, 0xE1, 0x73, 0xF5, 0xDA)),  # m-mmmm=1
                    bytes((0xC4, 0xE2, 0x73, 0xF6, 0xDA)),  # opcode F6
                ]
                for code in bad:
                    with self.assertRaises(module.base.ToolError):
                        module.decode(code + b"\x90" * 8, VA)
                form = module.decode(good + b"\x90" * 8, VA)
                self.assertEqual(form["len"], len(good))
                self.assertEqual(form["bytes"], good)

    def test_bsf_sibling_still_decodes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                form = module.decode(bytes.fromhex("0fbcc2") + b"\x90" * 8, VA)
                self.assertEqual(form["op"], 0x0FBC)


if __name__ == "__main__":
    unittest.main()
