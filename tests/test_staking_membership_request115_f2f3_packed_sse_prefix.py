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
# Native-verified #UD (SIGILL): F2/F3 mandatory prefix on packed SSE forms
# defined only with no prefix / 66h (0F13/14/15/28/29/54/55/56/57), and
# F2h on forms defined with no prefix / 66h / F3h (0F16/6F/7F).
INVALID = ("f20f28ca", "f30f28ca", "f20f29ca", "f30f29ca", "f20f14ca",
           "f30f14ca", "f20f15ca", "f30f15ca", "f20f57ca", "f30f57ca",
           "f20f54ca", "f30f55ca", "f20f1308", "f30f1308", "66f20f28ca",
           "f20f16ca", "f20f6fca", "f20f7fca", "f3f20f6fca")
# Valid controls still decode: plain/66h packed forms, F3h MOVDQU/MOVSHDUP,
# F2/F3 scalar forms.
VALID = ("0f28ca", "660f28ca", "0f29ca", "0f14ca", "0f15ca",
         "0f57ca", "660f57ca", "0f54ca", "660f54ca",
         "660f6fca", "f30f6fca", "f30f7fca",
         "f2f30f6fca", "f20f58ca", "f30f58ca", "f20f1008", "f30f1008")
class F2F3PackedSsePrefixTests(unittest.TestCase):
    def test_refuses_f2_f3_packed_sse(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in INVALID:
                code = bytes.fromhex(text)
                with self.assertRaises(Exception, msg=(name, text)):
                    mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
            for text in VALID:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                self.assertTrue(getattr(row, "op", None), (name, text))
if __name__ == "__main__":
    unittest.main()
