import importlib, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['qty_map_entry_115', 'quantity_pass_x86_115']
def d64(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def f32(v): return struct.unpack("<I", struct.pack("<f", v))[0]
X1 = d64(1.0) | d64(2.0) << 64
X2 = d64(10.0) | d64(20.0) << 64
# (encoding, op, expected xmm1) with xmm1=[1.0,2.0], xmm2=[10.0,20.0].
# 66h is ignored when an F2/F3 mandatory prefix selects the scalar form.
CASES = (
    ("660f58ca", "addpd", d64(11.0) | d64(22.0) << 64),
    ("66f20f58ca", "addsd", d64(11.0) | d64(2.0) << 64),
    ("f2660f58ca", "addsd", d64(11.0) | d64(2.0) << 64),
    ("66f20f59ca", "mulsd", d64(10.0) | d64(2.0) << 64),
    ("66f20f5cca", "subsd", d64(-9.0) | d64(2.0) << 64),
    ("66f20f5eca", "divsd", d64(0.1) | d64(2.0) << 64),
    ("66f20f5fca", "maxsd", d64(10.0) | d64(2.0) << 64),
    # Scalar-single cases run with low dwords f32(1.0)/f32(10.0) (see below).
    ("66f30f58ca", "addss", (X1 & ~0xFFFFFFFF) | f32(11.0)),
    ("f3660f58ca", "addss", (X1 & ~0xFFFFFFFF) | f32(11.0)),
    ("66f30f59ca", "mulss", (X1 & ~0xFFFFFFFF) | f32(10.0)),
    ("66f30f7eca", "movq", d64(10.0)),
    ("f3660f7eca", "movq", d64(10.0)),
)
class Scalar66ShadowTests(unittest.TestCase):
    def test_scalar_66_shadow(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text, op, want in CASES:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                self.assertEqual(row.op, op, (name, text))
                self.assertEqual(row.size, len(code), (name, text))
                try:
                    machine = mod.Machine(None)
                except Exception:
                    machine = mod.Machine()
                machine.xmm = [0] * 16
                machine.xmm[1] = X1
                machine.xmm[2] = X2
                if op.endswith("ss"):
                    machine.xmm[1] = (X1 & ~0xFFFFFFFF) | f32(1.0)
                    machine.xmm[2] = (X2 & ~0xFFFFFFFF) | f32(10.0)
                machine.regs = [0] * 16
                machine.step(row)
                self.assertEqual(machine.xmm[1], want, (name, text))
if __name__ == "__main__":
    unittest.main()
