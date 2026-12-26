import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['action_timed_router_115', 'action_wire_nonce_admission_115', 'action_wire_signing_digest_115', 'book_peer_clear_115', 'book_slab_link_115', 'bridge_eth_event_wire_115']
SRC = 0x44444444333333332222222211111111
# imm8 0x1b reverses each group of four lanes.
CASES = (
    ("660f70ca1b", "pshufd", 0x11111111222222223333333344444444),
    ("f20f70ca1b", "pshuflw", 0x44444444333333331111111122222222),
    ("f30f70ca1b", "pshufhw", 0x33333333444444442222222211111111),
    # 66h is ignored when an F2/F3 mandatory prefix is present, in either order.
    ("66f20f70ca1b", "pshuflw", 0x44444444333333331111111122222222),
    ("f2660f70ca1b", "pshuflw", 0x44444444333333331111111122222222),
    ("66f30f70ca1b", "pshufhw", 0x33333333444444442222222211111111),
    ("f3660f70ca1b", "pshufhw", 0x33333333444444442222222211111111),
    # Between F2 and F3 the last prefix wins.
    ("f2f30f70ca1b", "pshufhw", 0x33333333444444442222222211111111),
    ("f3f20f70ca1b", "pshuflw", 0x44444444333333331111111122222222),
)
class PshufPrefixTests(unittest.TestCase):
    def test_pshuf_mandatory_prefix(self):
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
                machine.xmm[1] = SRC
                machine.xmm[2] = SRC
                machine.regs = [0] * 16
                machine.step(row)
                self.assertEqual(machine.xmm[1], want, (name, text))
if __name__ == "__main__":
    unittest.main()
