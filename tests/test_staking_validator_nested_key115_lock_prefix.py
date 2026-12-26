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
# LOCK (F0h) is only encodable on read-modify-write memory forms;
# lock nop / lock movaps / lock fence / register-destination forms
# raise #UD on hardware (native SIGILL).
FAULTS = ('f090', 'f00f1f08', 'f00f28ca', 'f0660fefca', 'f00faee8', 'f001c3', 'f08903', 'f00fc1c3', 'f03903')
VALIDS = ('f00103', 'f08703', 'f00fb103', 'f0ff03', 'f00fab03', 'f00fc103', 'f0f71b', 'f0830301', '90', '0f1f08', '0f28ca', '660fefca', '0faee8', '0103')
def decode(mod, text):
    code = bytes.fromhex(text)
    return mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
class LockPrefixTests(unittest.TestCase):
    def test_non_lockable_refused(self):
        mod = importlib.import_module('staking_validator_nested_key115')
        for text in FAULTS:
            with self.assertRaises(Exception, msg=text):
                decode(mod, text)
    def test_lockable_and_plain_still_decode(self):
        mod = importlib.import_module('staking_validator_nested_key115')
        for text in VALIDS:
            decode(mod, text)
if __name__ == "__main__":
    unittest.main()
