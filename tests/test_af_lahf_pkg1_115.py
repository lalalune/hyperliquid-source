import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def run(mod, raw):
    data = bytes(raw).ljust(64, b"\x90")
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.regs[4] = mod.STACK_TOP - 0x100
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    m.calls = {}; m.slots = {}; m.cache = {}; m.seen = set(); m.steps = 0; m.xmm = [0] * 16
    mem = mod.Memory.__new__(mod.Memory)
    mem.image = None; mem.stack = bytearray(mod.STACK_SIZE); mem.heap = bytearray(mod.HEAP_SIZE)
    mem.stack_base = mod.STACK_TOP - mod.STACK_SIZE; mem.statics = {}
    mem.fresh = (bytes(mod.STACK_SIZE), bytes(mod.HEAP_SIZE)); mem.overlay = None
    m.memory = mem
    va = 0
    while va < len(raw):
        row = mod.decode(lambda a, n: data[a:a + n], va)
        va = m.step(row) or row.next
    return m
NAMES = ['consensus_round_floor_115', 'consensus_signer_front_115', 'oi_fold_scale_115', 'oi_price_gate_115']
class AfFlagTests(unittest.TestCase):
    def test_af(self):
        for name in NAMES:
            mod = load(name)
            with self.subTest(name=name):
                # cmp al,1 with AL=0x10 borrows from bit 4: AF=1, PF=1.
                m = run(mod, [0xB8,0x10,0,0,0, 0x3C,0x01, 0x9F])
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x16)
                # cmp al,0x10: ZF=1, PF=1, AF=0 (control).
                m = run(mod, [0xB8,0x10,0,0,0, 0x3C,0x10, 0x9F])
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x46)
                # SAHF loads AF from AH bit 4; LAHF reads it back.
                m = run(mod, [0xB8,0x00,0x10,0,0, 0x9E, 0x9F])
                self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x12)
if __name__ == "__main__":
    unittest.main()
