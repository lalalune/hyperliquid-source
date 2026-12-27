import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import node115_scheduled_factor as mod  # noqa: E402
class Img:
    def __init__(self, raw):
        self.raw = raw
    def read(self, va, n):
        return (self.raw + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
def dec(code, target):
    return mod.branch(Img(bytes.fromhex(code)), 0x1000, "je", target)
class T(unittest.TestCase):
    def test_prefix_branches_decode(self):
        self.assertEqual(dec("7402", 0x1004)[0], "je")
        self.assertEqual(dec("2e7402", 0x1005)[1], 0x1003)
        self.assertEqual(dec("487402", 0x1005)[0], "je")
        self.assertEqual(dec("f37402", 0x1005)[0], "je")
        self.assertEqual(dec("2e0f8402000000", 0x1009)[0], "je")
        self.assertEqual(dec("480f8402000000", 0x1009)[0], "je")
        self.assertEqual(dec("660f840200", 0x1007)[3].hex(), "660f840200")
    def test_fault_forms_refused(self):
        for code in ("f07402", "2e" * 14 + "7402"):
            with self.assertRaises(Exception, msg=code):
                dec(code, 0x1005)
if __name__ == "__main__":
    unittest.main()
