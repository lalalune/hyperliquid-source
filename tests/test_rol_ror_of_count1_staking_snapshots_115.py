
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

class RolRorOfTests(unittest.TestCase):
    def test_of_only_count1(self):
        for name in ("staking_validator_snapshot115", "staking_snapshot_members115"):
            mod = load(name)
            # rol rax,2 / ror rax,2 with stale OF set: OF must survive.
            for raw in ([0x48,0xC1,0xC0,0x02], [0x48,0xC1,0xC8,0x02]):
                m = run(mod, raw, {0: 1}, of=True)
                self.assertTrue(m.of, (name, raw))
            # rol rax,1 with rax=1<<62: result MSB=1, CF=0 -> OF=1.
            m = run(mod, [0x48,0xC1,0xC0,0x01], {0: 1 << 62}, of=False)
            self.assertTrue(m.of, name)
            # ror rax,1 with rax=1: result MSB=1, bit62=0 -> OF=1.
            m = run(mod, [0x48,0xC1,0xC8,0x01], {0: 1}, of=False)
            self.assertTrue(m.of, name)
if __name__ == "__main__":
    unittest.main()
