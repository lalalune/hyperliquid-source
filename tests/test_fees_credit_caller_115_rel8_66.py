import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'token_decimal_scaling_115'):
    sys.modules.setdefault(_n, _Stub(_n))
if "elf_index" in sys.modules:
    sys.modules["elf_index"].sections = lambda data: []
if "fde_extents" in sys.modules:
    sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import fees_credit_caller_115 as target  # noqa: E402

VA = 0x12340000
def _target(code):
    ins = target.decode(lambda a, n: (code + b"\x90" * 32)[:n], VA)
    return ins.target

class Rel8Data16Tests(unittest.TestCase):
    def test_66_rel8_truncates_rip16(self):
        self.assertEqual(_target(bytes.fromhex("66eb00")), 0x0003)
        self.assertEqual(_target(bytes.fromhex("667400")), 0x0003)
        self.assertEqual(_target(bytes.fromhex("66ebfe")), 0x0001)
    def test_controls_unchanged(self):
        self.assertEqual(_target(bytes.fromhex("eb00")), VA + 2)
        self.assertEqual(_target(bytes.fromhex("7400")), VA + 2)
        self.assertEqual(_target(bytes.fromhex("6648eb00")), VA + 4)

if __name__ == "__main__":
    unittest.main()
