import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import re11_storage_account_extcodecopy115 as target  # noqa: E402
VA = 0x12340000
def _form(code):
    form = target.decode(code + b"\x90" * 32, VA)
    return form["rep"], form["f2"]
class F2F3OrderTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        # F3 F2 0F BD is BSR (rep cleared); F2 F3 0F BC is TZCNT (f2 cleared);
        # F3 F2 0F BC is BSF. The executor keys LZCNT/TZCNT vs BSR/BSF off rep.
        self.assertEqual(_form(bytes.fromhex("f3f20fbdc0")), (False, True))
        self.assertEqual(_form(bytes.fromhex("f2f30fbcc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("f3f20fbcc0")), (False, True))
    def test_controls_unchanged(self):
        self.assertEqual(_form(bytes.fromhex("f30fbdc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("0fbdc0")), (False, False))
        self.assertEqual(_form(bytes.fromhex("f30fbcc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("0fbcc0")), (False, False))
if __name__ == "__main__":
    unittest.main()
