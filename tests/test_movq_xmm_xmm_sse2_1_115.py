import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
MODULES = ['action_timed_router_115', 'action_wire_nonce_admission_115', 'action_wire_signing_digest_115', 'bole_rate115', 'book_peer_clear_115', 'book_slab_link_115']
class T(unittest.TestCase):
    def test_movq_xmm_xmm(self):
        # F3 0F 7E C8: movq xmm1, xmm0 copies the low qword, zeroing bits 127:64.
        for name in MODULES:
            m = __import__(name)
            code = b"\xf3\x0f\x7e\xc8"
            ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
            mach = m.Machine.__new__(m.Machine)
            mach.regs = [0] * 16
            mach.xmm = [(0xDEAD << 64) | 0x1122334455667788, (1 << 128) - 1] + [0] * 14
            mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None)
            mach.step(ins)
            self.assertEqual(mach.xmm[1], 0x1122334455667788, name)
if __name__ == "__main__":
    unittest.main()
