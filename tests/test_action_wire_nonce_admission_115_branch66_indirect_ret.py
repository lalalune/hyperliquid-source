import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115'):
    if _n != 'action_wire_nonce_admission_115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import action_wire_nonce_admission_115 as target  # noqa: E402

def _run(code):
    row = target.decode(lambda va, n: (code + b"\x90" * 32)[:n], 0x1000)
    mach = target.Machine(None)
    hb = getattr(target, 'HEAP_BASE', 0x600000000)
    st = getattr(target, 'STACK_TOP', 0x7ff000000)
    mach.regs = [0] * 16
    mach.xmm = [0] * 16
    mach.regs[0] = 0x1122334455667721
    mach.regs[3] = hb + 0x100
    mach.regs[4] = st - 0x100
    mach.regs[5] = hb + 0x180
    try:
        mach.memory.heap[0x100:0x140] = bytes(range(0x21, 0x61))
        mach.memory.stack[-0x200:] = bytes([0xA5]) * 0x200
        struct.pack_into('<Q', mach.memory.stack,
                         len(mach.memory.stack) - 0x100, 0x1122334455667788)
    except Exception:
        pass
    pc = mach.step(row)
    return pc, mach.regs[4] - (st - 0x100)

class Branch66Tests(unittest.TestCase):
    def test_66_indirect_jmp_ret_truncate16(self):
        # 66 ff e0 = jmp *%ax; 66 c3 = retw (pop 2 bytes, RIP low 16)
        self.assertEqual(_run(bytes.fromhex("66ffe0")), (0x7721, 0))
        self.assertEqual(_run(bytes.fromhex("66c3")), (0x7788, 2))
    def test_controls_unchanged(self):
        self.assertEqual(_run(bytes.fromhex("ffe0")),
                         (0x1122334455667721, 0))
        self.assertEqual(_run(bytes.fromhex("6648ffe0")),
                         (0x1122334455667721, 0))

        self.assertEqual(_run(bytes.fromhex("c3")),
                         (0x1122334455667788, 8))

if __name__ == "__main__":
    unittest.main()
