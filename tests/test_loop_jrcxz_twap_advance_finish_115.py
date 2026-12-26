#!/usr/bin/env python3
"""LOOP/LOOPE/LOOPNE/JRCXZ (E2/E1/E0/E3) in two #115 tools.

Both evaluators decode and execute the rel8 Jcc (70-7F) and JMP
(EB) branches, but the count branches fell through to
"undecodable opcode 0xe0..0xe3" in both.  Per Intel SDM, LOOP,
LOOPE and LOOPNE decrement RCX (wrapping) and branch while it
is nonzero, LOOPE additionally requiring ZF=1 and LOOPNE ZF=0;
JRCXZ branches iff RCX is zero without decrementing it.  None
of the four affects EFLAGS.
"""
import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
MODULES = [load("twap_advance_115"), load("twap_finish_115")]
class Img:
    blob = b""
def step(module, hexcode, rcx, zf=False):
    code = bytes.fromhex(hexcode)
    row = module.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0x1000)
    machine = module.Machine(Img())
    machine.regs[module.RCX] = rcx
    machine.zf = machine.cf = machine.sf = zf
    pc = machine.step(row)
    return row, machine, pc
class LoopJrcxzTest(unittest.TestCase):
    def test_sibling_rel8_branches_still_work(self):
        for m in MODULES:
            self.assertEqual(step(m, "7405", 7, zf=True)[2], 0x1007)
            self.assertEqual(step(m, "7405", 7)[2], 0x1002)
            self.assertEqual(step(m, "ebfe", 7)[2], 0x1000)
    def test_decode_names_and_targets(self):
        for m in MODULES:
            for hexcode, op in (("e0fe", "loopne"), ("e1fe", "loope"),
                                ("e2fe", "loop"), ("e305", "jrcxz")):
                row, _, _ = step(m, hexcode, 2, zf=True)
                self.assertEqual((row.op, row.size), (op, 2))
            self.assertEqual(step(m, "e305", 0)[0].target, 0x1007)
    def test_loop_decrements_then_tests(self):
        for m in MODULES:
            _, mach, pc = step(m, "e2fe", 3)
            self.assertEqual((mach.regs[m.RCX], pc), (2, 0x1000))
            _, mach, pc = step(m, "e2fe", 1)
            self.assertEqual((mach.regs[m.RCX], pc), (0, 0x1002))
            # RCX=0 wraps to 2**64-1, so the branch is taken.
            _, mach, pc = step(m, "e2fe", 0)
            self.assertEqual((mach.regs[m.RCX], pc),
                             (0xFFFFFFFFFFFFFFFF, 0x1000))
    def test_loope_loopne_also_test_zf(self):
        for m in MODULES:
            self.assertEqual(step(m, "e1fe", 2, zf=True)[2], 0x1000)
            self.assertEqual(step(m, "e1fe", 2)[2], 0x1002)
            self.assertEqual(step(m, "e0fe", 2)[2], 0x1000)
            self.assertEqual(step(m, "e0fe", 2, zf=True)[2], 0x1002)
            # A count reaching zero falls through either way.
            self.assertEqual(step(m, "e1fe", 1, zf=True)[2], 0x1002)
            self.assertEqual(step(m, "e0fe", 1)[2], 0x1002)
    def test_jrcxz_does_not_decrement(self):
        for m in MODULES:
            _, mach, pc = step(m, "e305", 0)
            self.assertEqual((mach.regs[m.RCX], pc), (0, 0x1007))
            _, mach, pc = step(m, "e305", 1)
            self.assertEqual((mach.regs[m.RCX], pc), (1, 0x1002))
    def test_flags_untouched(self):
        for m in MODULES:
            for hexcode in ("e0fe", "e1fe", "e2fe", "e3fe"):
                _, mach, _ = step(m, hexcode, 2, zf=True)
                self.assertTrue(mach.zf and mach.cf and mach.sf)
                _, mach, _ = step(m, hexcode, 2)
                self.assertFalse(mach.zf or mach.cf or mach.sf)
if __name__ == "__main__":
    unittest.main()
