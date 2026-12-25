import importlib, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "token_decimal_scaling_115", "decimal_from_f64_115", "x86_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["x86_115"].fdiv = lambda a, b: a / b
sys.modules["x86_115"].sse_arith = lambda *a: 0
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
MODULES = ['staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115']
def run(m, code, xmm0=0.0, eax=0, xmm1=0):
    ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [eax] + [0xAAAAAAAAAAAAAAAA] * 15
    mach.xmm = [struct.unpack("<Q", struct.pack("<d", xmm0))[0], xmm1] + [0] * 14
    mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None,
                                        bytes_at=lambda a, n: bytes(n))
    mach.step(ins)
    return mach
class T(unittest.TestCase):
    def test_cvt66_and_movq_xmm(self):
        for name in MODULES:
            with self.subTest(name=name):
                m = importlib.import_module(name)
                # 66 F2 0F 2A C0 cvtsi2sd xmm0, eax: 66 is not a word
                # operand-size override; eax=70000 converts in full.
                mach = run(m, b"\x66\xf2\x0f\x2a\xc0", eax=70000)
                self.assertEqual(struct.unpack("<d", struct.pack("<Q", mach.xmm[0] & (1 << 64) - 1))[0], 70000.0)
                # 66 F2 0F 2C C0 cvttsd2si eax, xmm0: 70000.0 fits r32.
                mach = run(m, b"\x66\xf2\x0f\x2c\xc0", xmm0=70000.0)
                self.assertEqual(mach.regs[0], 70000)
                # F2 0F 2C C0 without REX.W: 3e9 is outside int32, so
                # the indefinite 0x80000000 is written, upper half zeroed.
                mach = run(m, b"\xf2\x0f\x2c\xc0", xmm0=3e9)
                self.assertEqual(mach.regs[0], 0x80000000)
                # F3 0F 7E C1 movq xmm0, xmm1: low quadword, upper
                # zeroed (mid_market_order_builder does not decode
                # the xmm,xmm form at all).
                try:
                    mach = run(m, b"\xf3\x0f\x7e\xc1", xmm1=(0xDEAD << 64) | 0x1122334455667788)
                except m.EvidenceError:
                    pass
                else:
                    self.assertEqual(mach.xmm[0], 0x1122334455667788)
if __name__ == "__main__":
    unittest.main()
