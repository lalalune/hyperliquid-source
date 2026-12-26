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
import vaults_transfer_wrappers_115 as target  # noqa: E402
VA = 0x12340000
def _op(code):
    return target.decode(lambda a, n: (code + b"\x90" * 32)[:n], VA).op
class F2F3OrderTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        self.assertEqual(_op(bytes.fromhex("f3f20fbdc0")), "bsr")
        self.assertEqual(_op(bytes.fromhex("f2f30fbcc0")), "tzcnt")
        self.assertEqual(_op(bytes.fromhex("f3f20fbcc0")), "bsf")
        self.assertEqual(_op(bytes.fromhex("f2f30fb8c0")), "popcnt")
        with self.assertRaises(Exception):
            _op(bytes.fromhex("f3f20fb8c0"))
    def test_controls_unchanged(self):
        self.assertEqual(_op(bytes.fromhex("f30fbdc0")), "lzcnt")
        self.assertEqual(_op(bytes.fromhex("0fbdc0")), "bsr")
        self.assertEqual(_op(bytes.fromhex("f30fbcc0")), "tzcnt")
        self.assertEqual(_op(bytes.fromhex("0fbcc0")), "bsf")
        self.assertEqual(_op(bytes.fromhex("f20fbcc0")), "bsf")
        self.assertEqual(_op(bytes.fromhex("f30fb8c0")), "popcnt")

if __name__ == "__main__":
    unittest.main()
