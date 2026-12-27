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
import node115_referrer_action as mod  # noqa: E402
def dec(code):
    return mod.decode_branch(0x1000, bytes.fromhex(code))
class T(unittest.TestCase):
    def test_prefix_branches_decode(self):
        self.assertEqual(dec("7402"), 0x1004)
        self.assertEqual(dec("2e7402"), 0x1005)
        self.assertEqual(dec("487402"), 0x1005)
        self.assertEqual(dec("f37402"), 0x1005)
        self.assertEqual(dec("2e0f8402000000"), 0x1009)
        self.assertEqual(dec("480f8402000000"), 0x1009)
        self.assertEqual(dec("660f840200"), 0x1007)
    def test_fault_forms_refused(self):
        for code in ("f07402", "2e" * 14 + "7402", "740290", "0f84020000"):
            with self.assertRaises(Exception, msg=code):
                dec(code)
if __name__ == "__main__":
    unittest.main()
