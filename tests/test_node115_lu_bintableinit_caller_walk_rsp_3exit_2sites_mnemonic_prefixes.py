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
import node115_lu_bintableinit_caller_walk_rsp_3exit_2sites as mod  # noqa: E402
def line(byte_text, mnemonic, operands=""):
    return (" 1000:\t%s \t%s %s" % (byte_text, mnemonic, operands)).rstrip()
class T(unittest.TestCase):
    def test_prefix_mnemonics_skipped(self):
        self.assertEqual(mod.mnemonic_of(line("f3 c3", "repz", "ret")), "ret")
        self.assertEqual(mod.operands_of(line("f3 c3", "repz", "ret")), "")
        self.assertEqual(mod.mnemonic_of(line("f0 48 01 d8", "lock", "add %rbx,(%rax)")), "add")
        self.assertEqual(mod.operands_of(line("f0 48 01 d8", "lock", "add %rbx,(%rax)")), "%rbx,(%rax)")
        self.assertEqual(mod.mnemonic_of(line("f3 a4", "rep", "movsb")), "movsb")
        self.assertEqual(mod.mnemonic_of(line("f2 ae", "repne", "scas %es:(%rdi),%al")), "scas")
        self.assertEqual(mod.operands_of(line("f2 ae", "repne", "scas %es:(%rdi),%al")), "%es:(%rdi),%al")
        self.assertEqual(mod.mnemonic_of(line("f2 eb 02", "bnd", "jmp 1005")), "jmp")
        self.assertEqual(mod.mnemonic_of(line("c3", "ret")), "ret")
        self.assertEqual(mod.mnemonic_of(line("48 89 d8", "mov", "%rbx,%rax")), "mov")
        self.assertEqual(mod.operands_of(line("48 89 d8", "mov", "%rbx,%rax")), "%rbx,%rax")
if __name__ == "__main__":
    unittest.main()
