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
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
# 90+r is xchg rAX, r; with REX.B the register is r8, so 41 90 is
# xchg eax, r8d and 49 90 is xchg rax, r8 -- not a nop. Only the
# REX.B-less 90 (and F3 90 pause) is a nop. Native oracle: 4190
# swaps eax/r8d (zero-extending both), 4990 swaps rax/r8, 90 no-op.
MODULES = ("re015_btreeset_u32_115", "re11_blockhash_create115",
           "re11_call_family115", "re11_context_memory_log115",
           "re11_storage_account_extcodecopy115", "re11_storage_warm115",
           "re11_warm_table115", "re16_state_compose115",
           "re21_caller_deduct115", "re21_transfer_balance115",
           "vaults_transfer_wrappers_115")
RAX0, R80 = 0x1122334455667721, 0x2222222222222222
def run(mod, text):
    code = bytes.fromhex(text)
    if mod.__name__ == "vaults_transfer_wrappers_115":
        mach = mod.Machine(None)
        mach.regs = [0] * 16
        mach.regs[0], mach.regs[8] = RAX0, R80
        row = mod.decode(lambda va, n: (code + b"\x90" * 32)[:n], 0x1000)
        mach.step(row)
        return mach.regs[0], mach.regs[8]
    class Img:
        relative = {}
        def code(self, va, n):
            off = va - 0x1000
            return (code + b"\x90" * 32)[off:off + n] if off >= 0 else bytes(n)
        def read(self, va, n):
            return bytes(n)
        def section_of(self, va):
            return (None, None)
    mach = mod.Machine(Img())
    mach.add_region(0x600000100, 0x1000, bytes(0x1000))
    mach.regs = [0] * 16
    mach.regs[0], mach.regs[8] = RAX0, R80
    mach.step(0x1000)
    return mach.regs[0], mach.regs[8]
class XchgR8Rax90Tests(unittest.TestCase):
    def test_rex_b_90_swaps_r8_rax(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            # 41 90: xchg eax, r8d (32-bit, zero-extends both)
            self.assertEqual(run(mod, "4190"), (0x22222222, 0x55667721), name)
            # 49 90: xchg rax, r8 (64-bit)
            self.assertEqual(run(mod, "4990"), (R80, RAX0), name)
            # 66 41 90: xchg ax, r8w (16-bit, upper bits preserved)
            self.assertEqual(run(mod, "664190"),
                             (0x1122334455662222, 0x2222222222227721), name)
    def test_plain_90_still_nop(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            self.assertEqual(run(mod, "90"), (RAX0, R80), name)
            self.assertEqual(run(mod, "4890"), (RAX0, R80), name)
if __name__ == "__main__":
    unittest.main()
