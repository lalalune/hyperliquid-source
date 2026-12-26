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
MODULES = ['staking_listed_set115', 'staking_membership_request115', 'staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115']
# MOVAPD (66 0F 28/29), MOVDQA (66 0F 6F/7F) and the MOVQ store
# (66 0F D6) are defined only with the 66h mandatory prefix; adding
# F2/F3 (either order) raises #UD on hardware (native SIGILL below),
# it does not select the 66h form. 66h+F3h 0F 6F/7F is MOVDQU.
FAULT = ("66f30f2808", "f3660f2808", "66f20f2808", "f2660f2908",
         "66f30f2908", "66f20f6f08", "f2660f6f08", "66f20f7f08",
         "66f30fd608", "66f20fd608")
VALID = ("660f2808", "0f2808", "660f2908", "660f6f08", "66f30f6f08",
         "66f30f7f08", "f30f6f08", "66f30f1008",
         "66f20f1008", "0f1008", "660f7f08")
def decode(mod, text):
    code = bytes.fromhex(text)
    try:
        return mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    except Exception:
        return mod.decode(code + b"\x90" * 32, 0x1000)
class PrefixMoveTests(unittest.TestCase):
    def test_66_f2f3_move_forms_refused(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in FAULT:
                with self.assertRaises(Exception, msg=(name, text)):
                    decode(mod, text)
    def test_valid_move_forms_still_decode(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in VALID:
                decode(mod, text)
if __name__ == "__main__":
    unittest.main()
