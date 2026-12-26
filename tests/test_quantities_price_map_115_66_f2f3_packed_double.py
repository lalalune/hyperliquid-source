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
MODULES = ['quantities_price_map_115', 'quantity_pass_x86_115', 're004_action_dispatch_115', 're007_oracle_dispatch_115', 're007_oracle_sum_115', 're008_listener_chan_115', 're19_json_number_tail_115']
# UNPCKHPD (66 0F 15), ANDPD/ANDNPD/ORPD/XORPD (66 0F 54/55/56/57)
# and PUNPCKLQDQ (66 0F 14) are defined only with the 66h mandatory
# prefix; adding F2/F3 (either order) raises #UD on hardware
# (native SIGILL), it does not select the 66h form.
FAULT = ("66f20f15ca", "f3660f1508", "66f30f54ca", "f2660f5408",
         "66f20f55ca", "66f30f56ca", "f3660f5608", "66f20f57ca",
         "f2660f5708", "66f30f14ca")
VALID = ("660f15ca", "0f15ca", "660f54ca", "0f54ca", "660f56ca",
         "660f57ca", "0f57ca", "f30f58ca", "66f30f6fca")
def decode(mod, text):
    code = bytes.fromhex(text)
    try:
        return mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    except Exception:
        return mod.decode(code + b"\x90" * 32, 0x1000)
class PrefixPackedDoubleTests(unittest.TestCase):
    def test_66_f2f3_packed_double_forms_refused(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in FAULT:
                with self.assertRaises(Exception, msg=(name, text)):
                    decode(mod, text)
    def test_valid_forms_still_decode(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in VALID:
                decode(mod, text)
if __name__ == "__main__":
    unittest.main()
