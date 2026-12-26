import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115'):
    if _n != 're11_storage_account_extcodecopy115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import re11_storage_account_extcodecopy115 as target  # noqa: E402

def _decode(code):
    return target.decode(code + b"\x90" * 32, 0x1000)

class LockPrefixTests(unittest.TestCase):
    def test_lock_on_non_lockable_forms_refused(self):
        # Native x86-64 raises #UD (SIGILL) for each of these.
        for hx in ("f090", "f089c0", "f001c3", "f083c001",
                   "f0c70378563412", "f0ffc0"):
            with self.assertRaises(Exception, msg=hx):
                _decode(bytes.fromhex(hx))
    def test_lock_on_memory_rmw_and_plain_forms_unchanged(self):
        for hx in ("f00103", "f0ff03", "f0830301", "90", "89c0", "0103"):
            _decode(bytes.fromhex(hx))

if __name__ == "__main__":
    unittest.main()
