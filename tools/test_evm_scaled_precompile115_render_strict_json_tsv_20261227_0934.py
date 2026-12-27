import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import evm_scaled_precompile115 as m
class T(unittest.TestCase):
    def test_non_finite_json_refused(self):
        for bad in ({"x": float("inf")}, {"x": float("nan")}, {1: "x"}):
            with self.assertRaises(ValueError):
                m.render("x.json", bad)
    def test_missing_tsv_field_refused_not_blanked(self):
        with self.assertRaises(ValueError):
            m.render("x.tsv", [{"a": "1", "b": "2"}, {"a": "3"}])
    def test_exact_evidence_renders(self):
        self.assertEqual(m.render("x.tsv", [{"a": "1"}]), b"a\n1\n")
        self.assertIn(b'"x": 1', m.render("x.json", {"x": 1}))
if __name__ == "__main__":
    unittest.main()
