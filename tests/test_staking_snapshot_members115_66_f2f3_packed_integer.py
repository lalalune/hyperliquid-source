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
MODULES = ['staking_snapshot_members115', 'staking_validator_nested_key115', 'staking_validator_reference115', 'staking_validator_snapshot115', 'transport_hpack_decode_115', 'transport_hpack_encode_115']
# Native-verified #UD (SIGILL): an F2/F3 prefix, in either order with 66h,
# on 66h-mandatory packed-integer/SSE2 forms (PMOVMSKB, MOVMSKPD, PAND,
# PUNPCKLBW/LDQ, PCMPEQB/D, MOVD, PINSRW, PXOR, F2 MOVD-out). The F2/F3
# mandatory prefix shadows 66h; these do not execute as the 66h form.
INVALID = ("66f30fd7ca", "f3660fd7ca", "66f20fd7ca", "66f30f50ca",
           "f2660f50ca", "66f30fdbca", "66f20f60ca", "66f30f62ca",
           "66f30f6eca", "66f20f7eca", "66f30fc4ca1b", "66f30f74ca",
           "66f30fefca", "66f20fdbca")
# Valid controls still decode: plain 66h forms, 66h+F3h MOVDQU, 66h+F2h
# PSHUFLW, F2/F3 scalar forms, 66h+F3h SQRTSS/MOVQ.
VALID = ("660fd7ca", "660f50ca", "660f62ca", "660fc4ca1b",
         "66f30f6fca", "f30f6fca", "660f6fca", "66f20f70ca1b",
         "f20f58ca", "f30f58ca", "66f30f51ca", "66f30f7eca")
class F2F3Shadow66PackedIntegerTests(unittest.TestCase):
    def test_refuses_66_f2f3_packed_integer(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in INVALID:
                code = bytes.fromhex(text)
                with self.assertRaises(Exception, msg=(name, text)):
                    mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    def test_valid_forms_still_decode(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in VALID:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                self.assertTrue(getattr(row, "op", None), (name, text))
if __name__ == "__main__":
    unittest.main()
