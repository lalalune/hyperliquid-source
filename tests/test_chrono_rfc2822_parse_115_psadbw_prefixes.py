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
import chrono_rfc2822_parse_115 as target  # noqa: E402
VA = 0x1000
def _dec(code):
    b = bytes.fromhex(code) + b"\x90" * 16
    return target.decode_with_psadbw(lambda va, n: b[:n], VA)
class PsadbwPrefixTests(unittest.TestCase):
    def test_prefix_sequences_decode(self):
        for code, ln in (("660ff6c1", 4), ("66660ff6c1", 5), ("3e660ff6c1", 5),
                         ("662e0ff6c1", 5), ("48660ff6c1", 5), ("64660ff6c1", 5),
                         ("66670ff6c1", 5), ("66490ff6c1", 5), ("660ff603", 4)):
            row = _dec(code)
            self.assertEqual(row.op, "psadbw", code)
            self.assertEqual(row.next - VA, ln, code)
    def test_ud_prefixes_rejected(self):
        for code in ("f2660ff6c1", "66f20ff6c1", "f0660ff6c1", "0ff6c1"):
            with self.assertRaises(Exception, msg=code):
                _dec(code)
    def test_rex_extension_kept(self):
        self.assertEqual(_dec("66490ff6c1").a, ("x", 0))
        self.assertEqual(_dec("66490ff6c1").b, ("x", 9))
if __name__ == "__main__":
    unittest.main()
