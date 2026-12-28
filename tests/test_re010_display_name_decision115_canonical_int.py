import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import re010_display_name_decision115 as mod

class Run682(unittest.TestCase):
    def _text(self):
        observed = mod.classify(5, False, False)
        row = "\t".join(["5", "0", "0"] + list(observed))
        header = "\t".join(["length", "duplicate", "prior_rejection",
                            "predicted_path", "outer_tag",
                            "result_word", "predicted_mutation"])
        return header + "\n" + "\n".join(
            [row] * mod.EXPECTED_VECTORS) + "\n"
    def test_respelled_and_extra_column_refuse(self):
        text = self._text()
        for mutated in (text.replace("\n5\t", "\n0_5\t", 1),
                        text.replace("\n5\t", "\n 5 \t", 1),
                        text.replace("\n", "\tEXTRA\n", 1)):
            with self.assertRaises(ValueError):
                mod.verify_vectors(mutated)
    def test_canonical_control(self):
        self.assertEqual(mod.verify_vectors(self._text()),
                         mod.EXPECTED_VECTORS)
if __name__ == "__main__":
    unittest.main()
