import importlib.util, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'tools'))

def load(name):
    path = pathlib.Path(__file__).resolve().parent.parent / "tools" / name
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

MODULES = [load("transport_hpack_encode_115.py"), load("transport_hpack_decode_115.py")]

def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.cf = m.zf = m.sf = m.of = m.pf = False
    m.af = True  # stale defined value a shift must not preserve
    return m

class ShiftUndefAf(unittest.TestCase):
    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar"):
                m = machine(mod); m.regs[0] = 0x8000
                m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 1), width=8))
                self.assertIsNone(m.af, (mod.__name__, op))
    def test_rol_ror_poison_af(self):
        for mod in MODULES:
            for op in ("rol", "ror"):
                m = machine(mod); m.regs[0] = 0x8001
                m.step(mod.Insn(0, 1, op, ("r", 0), ("i", 1), width=8))
                self.assertIsNone(m.af, (mod.__name__, op))
    def test_shld_shrd_poison_af(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                m = machine(mod); m.regs[0] = 0x1234; m.regs[3] = 0x5678
                m.step(mod.Insn(0, 1, op, ("r", 0), ("r", 3), width=8, target=1))
                self.assertIsNone(m.af, (mod.__name__, op))
    def test_zero_count_shift_keeps_af(self):
        for mod in MODULES:
            m = machine(mod); m.regs[0] = 0x1234
            m.step(mod.Insn(0, 1, "shl", ("r", 0), ("i", 0), width=8))
            self.assertIs(m.af, True, mod.__name__)
    def test_add_sub_define_af(self):
        for mod in MODULES:
            m = machine(mod)
            m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
            m.add_sub(0x01, 0x01, 0, 8, False); self.assertIs(m.af, False)
            m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)
            m.add_sub(0x11, 0x01, 1, 8, True); self.assertIs(m.af, True)  # sbb carry-in bit-3 borrow
    def test_af_initialised(self):
        for mod in MODULES:
            src = pathlib.Path(mod.__file__).read_text()
            self.assertIn("self.pf = self.af = False", src)

if __name__ == "__main__":
    unittest.main()
