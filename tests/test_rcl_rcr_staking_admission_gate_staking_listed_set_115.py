#!/usr/bin/env python3
"""RCL/RCR shift group /2-/3 in two #115 tools.

Both evaluators decode and execute the sibling rotates ROL/ROR
(/0-/1) in the C0/C1/D0-D3 shift group, but RCL/RCR (/2-/3)
raised "unsupported shift" in both.  Per Intel SDM, RCL/RCR
rotate the operand through CF as a (bits+1)-bit ring; the count
is masked to 5 bits (6 for 64-bit operands) before the modulo,
CF takes the last bit rotated through, OF is defined only for a
count of 1, and SF/ZF/PF are unaffected.  A zero masked count
leaves the operand and flags untouched.
"""
import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
MODULES = [load("staking_admission_gate115"), load("staking_listed_set115")]
class Img:
    blob = b""
def step(module, hexcode, rax=0, rcx=0, cf=False):
    code = bytes.fromhex(hexcode)
    row = module.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0x1000)
    machine = module.Machine(Img())
    machine.regs[module.RAX] = rax
    machine.regs[module.RCX] = rcx
    machine.cf = cf
    machine.zf = machine.sf = machine.pf = True
    machine.of = False
    machine.step(row)
    return row, machine
class RclRcrTest(unittest.TestCase):
    def test_sibling_rotates_still_work(self):
        for m in MODULES:
            _, mach = step(m, "d1c0", rax=0x80000001)  # rol eax,1
            self.assertEqual((mach.regs[m.RAX], mach.cf), (3, True))
            _, mach = step(m, "d1c8", rax=0x80000001)  # ror eax,1
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0xC0000000, True))
    def test_decode_forms(self):
        for m in MODULES:
            for hexcode, op, size, width in (
                    ("d1d0", "rcl", 2, 4), ("d1d8", "rcr", 2, 4),
                    ("c1d003", "rcl", 3, 4), ("c1d803", "rcr", 3, 4),
                    ("d3d0", "rcl", 2, 4), ("d2d8", "rcr", 2, 1),
                    ("d0d0", "rcl", 2, 1), ("48d1d0", "rcl", 3, 8),
                    ("d110", "rcl", 2, 4)):
                code = bytes.fromhex(hexcode)
                row = m.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0x1000)
                self.assertEqual((row.op, row.size, row.width), (op, size, width))
    def test_rcl_rcr_through_carry(self):
        for m in MODULES:
            _, mach = step(m, "d1d0", rax=0x80000000, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf, mach.of), (1, True, True))
            _, mach = step(m, "d1d0", rax=0x40000000, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf, mach.of),
                             (0x80000001, False, True))
            _, mach = step(m, "d1d8", rax=1, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf, mach.of),
                             (0x80000000, True, True))
            _, mach = step(m, "d1d8", rax=0x80000000, cf=False)
            self.assertEqual((mach.regs[m.RAX], mach.cf, mach.of),
                             (0x40000000, False, True))
    def test_count_masking_and_ring_modulo(self):
        for m in MODULES:
            # imm8 33 masks to 1 for a 32-bit operand.
            _, mach = step(m, "c1d021", rax=0x12345678, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0x2468ACF1, False))
            # CL 34 masks to 2; the ring is 33 bits wide.
            _, mach = step(m, "d3d0", rax=0x12345678, rcx=34, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0x48D159E2, False))
            _, mach = step(m, "d3d8", rax=0x12345678, rcx=33, cf=False)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0x091A2B3C, False))
            # Byte operand: 9 rotations of the 9-bit ring are identity.
            _, mach = step(m, "c0d009", rax=0x123456FF, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0x123456FF, True))
    def test_zero_count_and_flags_untouched(self):
        for m in MODULES:
            _, mach = step(m, "c1d000", rax=0x80000000, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf, mach.of),
                             (0x80000000, True, False))
            _, mach = step(m, "d1d8", rax=2, cf=False)
            self.assertEqual(mach.regs[m.RAX], 1)
            self.assertTrue(mach.zf and mach.sf and mach.pf)
    def test_64bit_and_byte_widths(self):
        for m in MODULES:
            _, mach = step(m, "48d1d0", rax=0x8000000000000000, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (1, True))
            # Byte form preserves the upper bits of RAX.
            _, mach = step(m, "d0d0", rax=0x12345680, cf=True)
            self.assertEqual((mach.regs[m.RAX], mach.cf), (0x12345601, True))
if __name__ == "__main__":
    unittest.main()
