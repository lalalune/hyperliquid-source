import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import node115_lu_miss_caller_1site_arraywalk as mod  # noqa: E402
def dst(byte_text, mnemonic, operands=""):
    line = " 1000:\t%s \t%s %s" % (byte_text, mnemonic, operands)
    return mod.dst_reg(line.rstrip())
class T(unittest.TestCase):
    def test_prefix_mnemonics(self):
        self.assertEqual(dst("48 89 d8", "mov", "%rbx,%rax"), "%rax")
        self.assertEqual(dst("f0 48 01 d8", "lock", "add %rbx,(%rax)"), "(%rax)")
        self.assertEqual(dst("f0 48 0f c1 08", "lock", "xadd %rcx,(%rax)"), "(%rax)")
        self.assertIsNone(dst("f3 a4", "rep", "movsb"))
        self.assertIsNone(dst("f3 c3", "repz", "ret"))
        self.assertEqual(dst("f2 ae", "repne", "scas %es:(%rdi),%al"), "%al")
        self.assertEqual(dst("f0 48 ff 00", "lock", "incq (%rax)"), "(%rax)")
    def test_bare_prefix_refused(self):
        with self.assertRaises(Exception):
            dst("f0", "lock")
if __name__ == "__main__":
    unittest.main()
