import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115",
           "re11_transient_storage115", "token_decimal_scaling_115",
           "hip3_subrecord_helpers_115", "funding_rate115", "x86_115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115', 'transport_hpack_decode_115']
# Packed SSE m128 operands require 16-byte alignment (#GP otherwise);
# native execution raises SIGSEGV for every encoding below ([rax+1]:
# UNPCKLPS, PUNPCKLDQ, PSHUFD, PSHUFLW, SUBPD, PXOR, SQRTPS, ANDPS,
# CVTPD2PS, SHUFPD). They must not execute as unaligned loads.
UNALIGNED_FAULT = ("0f144801", "660f624801", "660f7048011b", "f20f7048011b",
                   "660f5c4801", "660fef4801", "0f514801", "0f544801",
                   "660f5a4801", "660fc648011b")
# Controls that execute natively: unaligned MOVUPS/MOVUPD/MOVDQU, scalar
# ADDSS m32, CVTPS2PD m64, UCOMISD m64, aligned packed forms, register form.
VALID = ("0f104801", "660f104801", "f30f6f4801", "f30f584801",
         "0f5a4801", "660f2e4801", "0f1408", "660f6208",
         "660f70081b", "0f14ca", "660f62ca")
def run(mod, text):
    code = bytes.fromhex(text)
    row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    try:
        machine = mod.Machine(None)
    except Exception:
        machine = mod.Machine()
    machine.regs = [0] * 16
    machine.regs[0] = mod.HEAP_BASE + 0x200
    machine.xmm = [0] * 16
    machine.xmm[1] = 0x0F0E0D0C0B0A09080706050403020100
    machine.xmm[2] = 0x1F1E1D1C1B1A19181716151413121110
    machine.memory.heap[0x200:0x240] = bytes(range(0x40))
    machine.step(row)
    return machine
class UnalignedPackedSseTests(unittest.TestCase):
    def test_unaligned_packed_m128_faults(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in UNALIGNED_FAULT:
                with self.assertRaises(Exception, msg=(name, text)):
                    run(mod, text)
    def test_aligned_and_unaligned_forms_still_execute(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in VALID:
                run(mod, text)
if __name__ == "__main__":
    unittest.main()
