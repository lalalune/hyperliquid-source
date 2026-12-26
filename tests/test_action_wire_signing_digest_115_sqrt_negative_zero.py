import importlib, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115",
           "re11_transient_storage115", "token_decimal_scaling_115",
           "hip3_subrecord_helpers_115", "funding_rate115", "x86_115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['action_wire_signing_digest_115', 'bole_index_writer_115', 'book_peer_links_115', 'book_slab_link_115', 'consensus_block_batch_115', 'consensus_round_floor_115']
def lanes32(*v): return int.from_bytes(b"".join(struct.pack("<I", x) for x in v), "little")
def lanes64(*v): return int.from_bytes(b"".join(struct.pack("<Q", x) for x in v), "little")
# Native-verified: sqrt(-0.0) is -0.0 (sign preserved), sqrt(+0.0) is +0.0.
# xmm2 lanes below; xmm1 preset is overwritten (packed) / low lane only (scalar).
CASES = (
    # SQRTPS xmm1, xmm2: [+0, -0, 1.0, -1.0] -> [+0, -0, 1.0, indefinite QNaN]
    ("0f51ca", lanes32(0x00000000, 0x80000000, 0x3F800000, 0xBF800000),
     lanes32(0x00000000, 0x80000000, 0x3F800000, 0xFFC00000)),
    # SQRTSS xmm1, xmm2: low lane -0 -> -0, upper lanes preserved
    ("f30f51ca", lanes32(0x80000000, 0x11111111, 0x22222222, 0x33333333),
     lanes32(0x80000000, 0x40000000, 0x40400000, 0x40800000)),
    # SQRTPD xmm1, xmm2: [-0, 1.0] -> [-0, 1.0]
    ("660f51ca", lanes64(0x8000000000000000, 0x3FF0000000000000),
     lanes64(0x8000000000000000, 0x3FF0000000000000)),
    # SQRTSD xmm1, xmm2: low lane -0 -> -0, upper lane preserved
    ("f20f51ca", lanes64(0x8000000000000000, 0x3FF0000000000000),
     lanes64(0x8000000000000000, 0x4080000040400000)),
)
X1 = lanes32(0x3F800000, 0x40000000, 0x40400000, 0x40800000)
class SqrtNegativeZeroTests(unittest.TestCase):
    def test_sqrt_preserves_sign_of_zero(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text, x2, want in CASES:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                try:
                    machine = mod.Machine(None)
                except Exception:
                    machine = mod.Machine()
                machine.xmm = [0] * 16
                machine.xmm[1] = X1
                machine.xmm[2] = x2
                machine.regs = [0] * 16
                machine.step(row)
                self.assertEqual(machine.xmm[1], want, (name, text))
if __name__ == "__main__":
    unittest.main()
