import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import bole_index_writer_115 as m
def run(code, value):
    ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [0xAAAAAAAAAAAAAAAA] * 16
    mach.xmm = [struct.unpack("<Q", struct.pack("<d", value))[0]] + [0] * 15
    mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None)
    mach.step(ins)
    return mach.regs[0]
class T(unittest.TestCase):
    def test_cvttsd2si_32bit_without_rexw(self):
        # F2 0F 2C C0: cvttsd2si eax, xmm0. 3e9 is outside int32, so the
        # indefinite value 0x80000000 is written and bits 63:32 zeroed.
        self.assertEqual(run(b"\xf2\x0f\x2c\xc0", 3e9), 0x80000000)
        self.assertEqual(run(b"\xf2\x0f\x2c\xc0", -2.9), 0xFFFFFFFE)
    def test_cvttsd2si_64bit_with_rexw_unchanged(self):
        self.assertEqual(run(b"\xf2\x48\x0f\x2c\xc0", 3e9), 3000000000)
        self.assertEqual(run(b"\xf2\x48\x0f\x2c\xc0", float("nan")), 1 << 63)
if __name__ == "__main__":
    unittest.main()
