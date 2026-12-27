import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: [], uleb=lambda *a: (0,0)))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

class UndefinedFlagConditionTests(unittest.TestCase):
    def cond(self, mod, flags, code):
        m = mod.Machine.__new__(mod.Machine); m.flags = flags; m.pc = 0
        return m.condition(code)
    def test_undefined_flags_are_unknown(self):
        mod = load("order_value_gate_115")
        # After MUL: ZF/SF/PF undefined, CF/OF concrete.
        mul = [False, None, None, False, None]
        for code in (4, 5, 8, 9, 10, 11, 12, 13, 14, 15):
            self.assertIsNone(self.cond(mod, mul, code), code)
        self.assertIs(self.cond(mod, mul, 3), True)   # JAE reads CF only (control)
        self.assertIs(self.cond(mod, mul, 1), True)   # JNO reads OF only (control)
        # After a symbolic SHR / count>1 shift: CF/OF/PF undefined.
        shr = [None, False, False, None, None]
        for code in (0, 1, 2, 3, 6, 7, 10, 11, 12, 13, 14, 15):
            self.assertIsNone(self.cond(mod, shr, code), code)
        self.assertIs(self.cond(mod, shr, 5), True)   # JNE reads ZF only (control)
        # Fully defined flags still evaluate (control).
        defined = [True, False, True, False, True]
        self.assertIs(self.cond(mod, defined, 2), True)
        self.assertIs(self.cond(mod, defined, 12), True)
        self.assertIs(self.cond(mod, defined, 15), False)
if __name__ == "__main__":
    unittest.main()
