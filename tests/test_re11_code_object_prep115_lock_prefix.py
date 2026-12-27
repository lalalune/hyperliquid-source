import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           'token_decimal_scaling_115', 'hip3_subrecord_helpers_115',
           'funding_rate115', 'x86_115'):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import re11_code_object_prep115 as target  # noqa: E402
VA = 0x1000
def _dec(code):
    return target.decode(bytes.fromhex(code) + b"\x90" * 16, VA)
class LockPrefixTests(unittest.TestCase):
    def test_lock_anywhere_in_prefixes(self):
        for code, ln in (("f0ff03", 3), ("66f0ff03", 4), ("f066ff03", 4),
                         ("f0f0ff03", 4), ("f00103", 3), ("f0830300", 4)):
            form = _dec(code)
            self.assertTrue(form.get("lock"), code)
            self.assertEqual(form["len"], ln, code)
    def test_lock_on_non_lockable_rejected(self):
        for code in ("f001c8", "f08b03", "f00303", "f0833b00"):
            with self.assertRaises(Exception, msg=code):
                _dec(code)
    def test_controls_unchanged(self):
        self.assertFalse(_dec("ff03").get("lock"))
        self.assertEqual(_dec("66ff03")["len"], 3)
if __name__ == "__main__":
    unittest.main()
