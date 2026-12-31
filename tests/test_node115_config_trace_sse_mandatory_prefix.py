import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "reproduce"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    _m.expected_unwind_count = lambda *a: 0
    _m.load_inventory = lambda *a: None
    sys.modules.setdefault(_n, _m)
import node115_config_trace as mod  # noqa: E402
def row(code):
    return mod.decode(bytes.fromhex(code), 0x1000)[0]
class T(unittest.TestCase):
    def test_mandatory_widths_and_names(self):
        self.assertEqual(row("f30f10c1")["width"], 32)
        self.assertEqual(row("f20f10c1")["width"], 64)
        self.assertEqual(row("660f10c1")["width"], 128)
        self.assertEqual(row("f30f58c1")["width"], 32)
        self.assertEqual(row("660f2ec1")["width"], 64)
        self.assertEqual(row("0f2ec1")["width"], 32)
        r = row("660f58c1")
        self.assertEqual((r["reg"], r["rm"]), ("xmm0", "xmm1"))
        r = row("660f6ec1")
        self.assertEqual((r["reg"], r["rm"], r["width"]), ("xmm0", "rcx", 32))
        r = row("3e0f10c1")
        self.assertEqual((r["kind"], r["size"]), ("sse_0x10", 4))
        self.assertEqual(row("670f1000")["kind"], "sse_0x10")
    def test_ud_mandatory_forms_refused(self):
        for code in ["f20f28c1", "f30f28c1", "f30f57c1", "f20f15c1",
                     "f20f62c1", "f20f2ec1", "f30f6ec1", "f20f7ec1",
                     "f00f10c1"]:
            with self.assertRaises(Exception, msg=code):
                row(code)
if __name__ == "__main__":
    unittest.main()
