"""Guard for the loop-subtest-masking fix in tools/test_node115_lockwait_caller_1site_bitmapdrain_dw_eh_pe_enc_size.py.

The personality-encoding loop asserted without subTest, so the
first failing encoding aborted the loop and the remaining encodings
were never exercised -- one regression masked the state of the rest.
Each encoding now runs in its own subTest.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "test_node115_lockwait_caller_1site_bitmapdrain_dw_eh_pe_enc_size.py"

class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_loop_uses_subtest(self):
        self.assertIn("with self.subTest(p_enc=p_enc):", self.source)
    def test_masking_demonstrated(self):
        # Positive control: without subTest a failure in case 1 means
        # case 2 never runs; with subTest both run.
        ran = []
        class Plain(unittest.TestCase):
            def test_loop(self):
                for x in (1, 2):
                    ran.append(x)
                    self.assertEqual(x, 99)
        unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(Plain))
        self.assertEqual(ran, [1])
        ran.clear()
        class Wrapped(unittest.TestCase):
            def test_loop(self):
                for x in (1, 2):
                    with self.subTest(x=x):
                        ran.append(x)
                        self.assertEqual(x, 99)
        unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(Wrapped))
        self.assertEqual(ran, [1, 2])

if __name__ == "__main__":
    unittest.main()
