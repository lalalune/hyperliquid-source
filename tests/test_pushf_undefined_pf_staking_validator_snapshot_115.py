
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

mod = load("staking_validator_snapshot115")
class PushfUndefinedPfTests(unittest.TestCase):
    def test_pushf_after_imul_refuses(self):
        # imul rax, rbx, 2 leaves PF undefined in this emulator.
        m = run(mod, [0x48, 0x6B, 0xC3, 0x02], {3: 21})
        self.assertIsNone(m.pf)
        data = bytes([0x9C]).ljust(16, b"\x90")
        row = mod.decode(lambda va, n: data[va:va + n], 0)
        m.regs[4] = mod.STACK_TOP - 0x100
        with self.assertRaises(mod.Halt):
            m.step(row)
    def test_pushf_defined_pf(self):
        m = run(mod, [0x9C], {4: mod.STACK_TOP - 0x100}, pf=True)
        self.assertEqual(m.memory.read(mod.STACK_TOP - 0x100 - 8, 8) & 0x204, 0x204)
if __name__ == "__main__":
    unittest.main()
