import importlib, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115",
           "re11_transient_storage115", "token_decimal_scaling_115",
           "hip3_subrecord_helpers_115", "funding_rate115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['bole_rate115', 'book_peer_links_115', 'risk_position_family115', 'risk_position_ratio115', 'twap_advance_115', 'twap_finish_115']
def d64(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def f32(v): return struct.unpack("<I", struct.pack("<f", v))[0]
X1 = d64(1.0) | d64(2.0) << 64
X2 = d64(10.0) | d64(20.0) << 64
# (encoding, op, expected xmm1 or None for decode-only), xmm1=[1.0,2.0], xmm2=[10.0,20.0].
# With both F2 and F3 present the LAST mandatory prefix selects the scalar form:
# F2 F3 is the F3 (single) form, F3 F2 is the F2 (double) form (native + objdump verified).
CASES = (
    ("f2f30f1008", "movss", None),
    ("f3f20f10ca", "movsd", d64(10.0) | d64(2.0) << 64),
    ("f2f30f58ca", "addss", X1),
    ("f3f20f58ca", "addsd", d64(11.0) | d64(2.0) << 64),
    ("f20f58ca", "addsd", d64(11.0) | d64(2.0) << 64),
    ("f30f58ca", "addss", X1),
)
class LastF2F3PrefixTests(unittest.TestCase):
    def test_last_f2f3_prefix_wins(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text, op, want in CASES:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                self.assertEqual(row.op, op, (name, text))
                self.assertEqual(row.size, len(code), (name, text))
                if want is None:
                    continue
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
                    want = (X1 & ~0xFFFFFFFF) | f32(11.0)
                machine.regs = [0] * 16
                machine.step(row)
                self.assertEqual(machine.xmm[1], want, (name, text))

    def test_movdqu_66_f3_is_unaligned(self):
        # 66 F3 / F3 66 0F 6F is MOVDQU (F3 mandatory, 66 ignored): an unaligned
        # memory operand executes natively; only bare 66 0F 6F (MOVDQA) faults.
        mod = importlib.import_module("book_peer_links_115")
        for text, op in (("66f30f6f08", "movx"), ("f3660f6f08", "movx"),
                         ("f30f6f08", "movx"), ("660f6f08", "movaps")):
            code = bytes.fromhex(text)
            row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
            self.assertEqual(row.op, op, text)

if __name__ == "__main__":
    unittest.main()
