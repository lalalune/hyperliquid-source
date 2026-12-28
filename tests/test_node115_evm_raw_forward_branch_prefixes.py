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
import node115_evm_raw_forward as mod  # noqa: E402
class Img:
    def __init__(self, raw):
        self.raw = raw
    def read(self, va, n, flags=2):
        return (self.raw + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
def dec(code):
    return mod.decode_branch(Img(bytes.fromhex(code)), 0x1000, 0x1000, 0x2000)
class T(unittest.TestCase):
    def test_prefix_branches_decode(self):
        self.assertEqual(dec("7402")[:2], ("je", 0x1004))
        self.assertEqual(dec("2e7402")[:2], ("je", 0x1005))
        self.assertEqual(dec("487402")[:2], ("je", 0x1005))
        self.assertEqual(dec("2e0f8402000000")[:2], ("je", 0x1009))
        self.assertEqual(dec("660f840200")[:2], ("je", 0x1007))
        self.assertEqual(dec("2eeb02")[:2], ("jmp", 0x1005))
        self.assertEqual(dec("48eb02")[:2], ("jmp", 0x1005))
        self.assertEqual(dec("2ee902000000")[:2], ("jmp", 0x1008))
        self.assertEqual(dec("66e90200")[:2], ("jmp", 0x1006))
        self.assertEqual(dec("2e7402")[2].hex(), "2e7402")
    def test_fault_forms_refused(self):
        for code in ("f07402", "f0eb02", "2e" * 14 + "7402"):
            with self.assertRaises(Exception, msg=code):
                dec(code)
if __name__ == "__main__":
    unittest.main()
