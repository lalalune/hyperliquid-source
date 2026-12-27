import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import x86_115 as target  # noqa: E402

VA = 0x12340000
HB = target.HEAP_BASE

def run(code):
    """src=aaaaa at HB, dst=aaabaaaa at HB+0x100, RCX=5, RAX='a', DF=0."""
    mach = target.Machine(None)
    mach.memory.heap[0:8] = b"aaaaaaaa"
    mach.memory.heap[0x100:0x108] = b"aaabaaaa"
    mach.regs[target.RAX] = ord("a")
    mach.regs[target.RCX] = 5
    mach.regs[target.RSI] = HB
    mach.regs[target.RDI] = HB + 0x100
    row = target.decode(lambda a, n: (code + b"\x90" * 32)[:n], VA)
    mach.step(row)
    return mach

class StringRepPrefixTests(unittest.TestCase):
    def test_f2_repeats_movs_stos_lods(self):
        # Native AMD: F2 A4 / F2 AA / F2 AC loop like REP (RCX 5 -> 0).
        m = run(bytes.fromhex("f2a4"))
        self.assertEqual(m.regs[target.RCX], 0)
        self.assertEqual(bytes(m.memory.heap[0x100:0x105]), b"aaaaa")
        m = run(bytes.fromhex("f2aa"))
        self.assertEqual(m.regs[target.RCX], 0)
        self.assertEqual(bytes(m.memory.heap[0x100:0x105]), b"aaaaa")
        m = run(bytes.fromhex("f2ac"))
        self.assertEqual(m.regs[target.RCX], 0)
        self.assertEqual(m.regs[target.RSI], HB + 5)

    def test_last_prefix_selects_repe_repne(self):
        # F2 F3 A6 = REPE CMPSB: stops at mismatch (index 3), RCX=1, ZF=0.
        m = run(bytes.fromhex("f2f3a6"))
        self.assertEqual((m.regs[target.RCX], m.zf), (1, False))
        self.assertEqual(m.regs[target.RSI], HB + 4)
        # F3 F2 A6 = REPNE CMPSB: stops after first equal byte, RCX=4, ZF=1.
        m = run(bytes.fromhex("f3f2a6"))
        self.assertEqual((m.regs[target.RCX], m.zf), (4, True))
        self.assertEqual(m.regs[target.RSI], HB + 1)
        # Same for SCASB.
        m = run(bytes.fromhex("f2f3ae"))
        self.assertEqual((m.regs[target.RCX], m.zf), (1, False))
        m = run(bytes.fromhex("f3f2ae"))
        self.assertEqual((m.regs[target.RCX], m.zf), (4, True))

    def test_controls_unchanged(self):
        m = run(bytes.fromhex("f3a4"))  # REP MOVSB
        self.assertEqual(m.regs[target.RCX], 0)
        m = run(bytes.fromhex("f2a6"))  # REPNE CMPSB
        self.assertEqual((m.regs[target.RCX], m.zf), (4, True))
        m = run(bytes.fromhex("f3a6"))  # REPE CMPSB
        self.assertEqual((m.regs[target.RCX], m.zf), (1, False))
        m = run(bytes.fromhex("a4"))  # plain MOVSB: RCX untouched
        self.assertEqual(m.regs[target.RCX], 5)
        self.assertEqual(m.regs[target.RSI], HB + 1)

if __name__ == "__main__":
    unittest.main()
