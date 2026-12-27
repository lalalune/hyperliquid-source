import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import digest_quorum_entry_builder_115 as m
class T(unittest.TestCase):
    def test_non_finite_and_coerced_shapes_refused(self):
        for bad in ({"x": float("nan")}, {"x": float("inf")}, {1: "x"}, {"y": (1, 2)}):
            with self.assertRaises(ValueError):
                m.render(bad)
    def test_exact_evidence_renders(self):
        self.assertEqual(m.render({"x": [1, "a", None, True]}),
                         b'{\n  "x": [\n    1,\n    "a",\n    null,\n    true\n  ]\n}\n')
if __name__ == "__main__":
    unittest.main()
