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
MODULES = ['staking_admission_gate115', 'staking_listed_set115', 'staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115']
# MOVAPS/MOVAPD (0F28/29) and MOVDQA (66 0F6F/7F) fault (#GP) on a
# 16-byte-unaligned memory operand; native execution raises SIGSEGV for
# every encoding below ([rax+1]). They must not execute as unaligned moves.
UNALIGNED_FAULT = ("0f284801", "660f284801", "660f6f4801",
                   "0f294801", "660f294801", "660f7f4801")
# Controls that execute natively: aligned forms, unaligned MOVUPS/MOVUPD/
# MOVDQU (incl. 66+F3 = MOVDQU), and register forms.
VALID = ("0f2808", "660f2808", "660f6f08", "0f2908", "660f7f08",
         "0f104801", "660f104801", "f30f6f4801", "f30f7f4801",
         "66f30f6f4801", "0f28ca", "660f6fca", "0f10ca")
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
    machine.memory.heap[0x200:0x220] = bytes(range(0x20))
    machine.step(row)
    return machine
class UnalignedAlignedSseMoveTests(unittest.TestCase):
    def test_unaligned_movaps_movapd_movdqa_fault(self):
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
            machine = run(mod, "0f2808")
            self.assertEqual(machine.xmm[1],
                             int.from_bytes(bytes(range(16)), "little"), name)
if __name__ == "__main__":
    unittest.main()
