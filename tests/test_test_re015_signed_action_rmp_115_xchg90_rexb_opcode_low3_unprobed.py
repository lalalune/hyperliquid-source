import importlib.util, os, pathlib, unittest
TOOL = "test_re015_signed_action_rmp_115_xchg90_rexb"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
def _make_machine(mode):
    class Machine:
        def __init__(self, img):
            self.img = img; self.regs = [0] * 16
        def step(self, va):
            data = self.img.code(va, 16); i = 0; p66 = False; rex = 0
            if data[i] == 0x66: p66 = True; i += 1
            if 0x40 <= data[i] <= 0x4f: rex = data[i]; i += 1
            op = data[i]
            if mode == "rex40" and rex in (0x40, 0x44) and op == 0x90:
                return
            if op == 0x90 and not (rex & 1):
                if p66 or rex & 8 or rex == 0:
                    return
                self.regs[0] &= 0xffffffff
                return
            if mode == "low3":
                target = 8 if rex & 1 else 0
            else:
                target = (op & 7) | (8 if rex & 1 else 0)
            width = 16 if p66 else 64 if rex & 8 else 32
            mask = (1 << width) - 1
            a, b = self.regs[0], self.regs[target]
            if width == 16:
                self.regs[0] = (a & ~mask) | (b & mask)
                self.regs[target] = (b & ~mask) | (a & mask)
            else:
                self.regs[0] = b & mask; self.regs[target] = a & mask
            if mode == "clobber":
                for r in range(16):
                    if r not in (0, 8): self.regs[r] = 0
    return Machine
_Correct = _make_machine("correct")
_Mutant = _make_machine("low3")
_sib = types.ModuleType("re015_signed_action_rmp_115"); _sib.Machine = _Correct
sys.modules["re015_signed_action_rmp_115"] = _sib

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok(replacement):
    saved = getattr(_sib, "Machine")
    setattr(_sib, "Machine", replacement)
    try:
        suite = unittest.TestLoader().loadTestsFromTestCase(m.TestRexB0x90Xchg)
        return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
    finally:
        setattr(_sib, "Machine", saved)

class T(unittest.TestCase):
    def test_defect_mutant_is_caught(self):
        self.assertFalse(_suite_ok(_Mutant))

    def test_control_correct_passes(self):
        self.assertTrue(_suite_ok(_Correct))

if __name__ == "__main__":
    unittest.main()
