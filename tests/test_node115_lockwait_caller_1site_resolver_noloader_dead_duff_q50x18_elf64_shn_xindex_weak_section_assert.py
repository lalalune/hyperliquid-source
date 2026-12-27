"""Guard for the weak-section-assert fix in tools/test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18_elf64_shn_xindex.py.

Two of the three tests only asserted ".shstrtab" in secs, so a
sections() that resolved the extended numbering to the wrong section
header (wrong offset/size/link) still passed. All three tests now
assert the exact section tuple, and the extended cases also assert
the sh0 field that carries the extended value.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18_elf64_shn_xindex.py"

class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_exact_section_tuple_asserted_in_every_test(self):
        exact = 'self.assertEqual(secs[".shstrtab"], (1, 3, 0, 0, 64, 11, 0, 0, 1, 0))'
        self.assertEqual(self.source.count(exact), 3)
    def test_no_presence_only_assert(self):
        self.assertNotIn('self.assertIn(".shstrtab", secs)', self.source)
    def test_presence_only_would_pass_wrong_header(self):
        # Positive control: presence passes on a wrong header, the
        # exact tuple does not.
        wrong = {".shstrtab": (1, 3, 0, 0, 999, 999, 0, 0, 1, 0)}
        self.assertIn(".shstrtab", wrong)
        self.assertNotEqual(wrong[".shstrtab"], (1, 3, 0, 0, 64, 11, 0, 0, 1, 0))

if __name__ == "__main__":
    unittest.main()
