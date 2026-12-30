import importlib.util, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'tools'))

def load(name):
    path = pathlib.Path(__file__).resolve().parent.parent / "tools" / name
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

COMPRESS = load("transport_lz4_compress_115.py")
STREAM = load("transport_lz4_stream_api_115.py")

def compress_machine():
    m = COMPRESS.Machine.__new__(COMPRESS.Machine)
    m.regs = [0] * 16
    m.cf = m.zf = m.sf = m.of = m.pf = False
    m.af = True  # stale defined value a shift must not preserve
    return m

def stream_machine():
    m = STREAM.Machine.__new__(STREAM.Machine)
    m.regs = [0] * 16
    m.flags = {'zf': 0, 'sf': 0, 'cf': 0, 'of': 0, 'pf': 0, 'af': 1}
    m.writes = {}; m.fills = []; m.trace = []
    return m

class ShiftUndefAf(unittest.TestCase):
    def test_compress_shl_shr_sar_poison_af(self):
        for op in ("shl", "shr", "sar"):
            m = compress_machine(); m.regs[0] = 0x8000
            m.step(COMPRESS.Insn(0, 1, op, ("r", 0), ("i", 1), width=8))
            self.assertIsNone(m.af, op)
    def test_compress_rol_ror_poison_af(self):
        for op in ("rol", "ror"):
            m = compress_machine(); m.regs[0] = 0x8001
            m.step(COMPRESS.Insn(0, 1, op, ("r", 0), ("i", 1), width=8))
            self.assertIsNone(m.af, op)
    def test_compress_shld_shrd_poison_af(self):
        for op in ("shld", "shrd"):
            m = compress_machine(); m.regs[0] = 0x1234; m.regs[3] = 0x5678
            m.step(COMPRESS.Insn(0, 1, op, ("r", 0), ("r", 3), width=8, target=1))
            self.assertIsNone(m.af, op)
    def test_stream_shl_shr_sar_poison_af(self):
        for op in ("shl", "shr", "sar"):
            m = stream_machine(); m.regs[0] = 0x8000
            m.step(STREAM.Insn(0, 1, op, bits=64, dst=("r", 0), imm=1))
            self.assertIsNone(m.flags['af'], op)
    def test_zero_count_shift_keeps_af(self):
        m = compress_machine(); m.regs[0] = 0x1234
        m.step(COMPRESS.Insn(0, 1, "shl", ("r", 0), ("i", 0), width=8))
        self.assertIs(m.af, True)
        m = stream_machine(); m.regs[0] = 0x1234
        m.step(STREAM.Insn(0, 1, "shl", bits=64, dst=("r", 0), imm=0))
        self.assertEqual(m.flags['af'], 1)
    def test_add_sub_define_af(self):
        m = compress_machine()
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        m.add_sub(0x01, 0x01, 0, 8, False); self.assertIs(m.af, False)
        m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)
        m.add_sub(0x11, 0x01, 1, 8, True); self.assertIs(m.af, True)  # sbb carry-in
        m = stream_machine()
        m.set_add(0x0F, 0x01, 64, False); self.assertEqual(m.flags['af'], 1)
        m.set_add(0x01, 0x01, 64, False); self.assertEqual(m.flags['af'], 0)
        m.set_add(0x10, 0x01, 64, True); self.assertEqual(m.flags['af'], 1)
        m.set_add(0x11, 0x01, 64, True, 1); self.assertEqual(m.flags['af'], 1)
    def test_af_initialised(self):
        src = pathlib.Path(COMPRESS.__file__).read_text()
        self.assertIn("self.pf = self.af = False", src)
        src = pathlib.Path(STREAM.__file__).read_text()
        self.assertIn("'pf': 0, 'af': 0", src)

if __name__ == "__main__":
    unittest.main()
