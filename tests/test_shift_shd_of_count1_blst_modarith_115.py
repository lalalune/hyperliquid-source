
import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def run(mod, raw, regs, pf=False, of=False):
    data = bytes(raw).ljust(16, b"\x90")
    row = mod.decode(lambda va, n: data[va:va + n], 0)
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.cf = m.zf = m.sf = False; m.of = of; m.pf = pf; m.af = False
    m.calls = {}; m.slots = {}; m.cache = {}; m.seen = set(); m.steps = 0; m.xmm = [0] * 16
    mem = mod.Memory.__new__(mod.Memory)
    mem.image = None; mem.stack = bytearray(mod.STACK_SIZE); mem.heap = bytearray(mod.HEAP_SIZE)
    mem.stack_base = mod.STACK_TOP - mod.STACK_SIZE; mem.statics = {}
    mem.fresh = (bytes(mod.STACK_SIZE), bytes(mod.HEAP_SIZE)); mem.overlay = None
    m.memory = mem
    for i, v in regs.items(): m.regs[i] = v
    m.step(row); return m

mod = load("node115_blst_modarith_exec")
class ShiftShdOfTests(unittest.TestCase):
    def run_code(self, raw, regs):
        cpu = mod.Cpu.__new__(mod.Cpu)
        cpu.image = None; cpu.patches = {i: b for i, b in enumerate(raw)}; cpu.cache = {}
        cpu.reset()
        for i, v in regs.items(): cpu.regs[i] = v
        cpu.step(); return cpu
    def test_count1_of(self):
        cases = [
            (bytes([0x48,0xD1,0xE0]), {0: 1 << 62}, 1),   # shl rax,1: OF=MSB^CF
            (bytes([0x48,0xD1,0xE0]), {0: 1}, 0),
            (bytes([0x48,0xD1,0xE8]), {0: 1 << 63}, 1),   # shr rax,1: OF=old MSB
            (bytes([0x48,0xD1,0xE8]), {0: 2}, 0),
            (bytes([0x48,0xD1,0xF8]), {0: 1 << 63}, 0),   # sar rax,1: OF=0
            (bytes([0x48,0x0F,0xA4,0xD8,0x01]), {0: 1 << 62, 3: 0}, 1),  # shld rax,rbx,1
            (bytes([0x48,0x0F,0xAC,0xD8,0x01]), {0: 0, 3: 1}, 1),        # shrd rax,rbx,1
            (bytes([0x48,0x0F,0xAC,0xD8,0x01]), {0: 0, 3: 0}, 0),
        ]
        for raw, regs, of in cases:
            with self.subTest(raw=raw.hex(), regs=regs):
                self.assertEqual(self.run_code(raw, regs).of, of)
if __name__ == "__main__":
    unittest.main()
