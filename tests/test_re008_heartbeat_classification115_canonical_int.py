import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import re008_heartbeat_classification115 as mod

class Run682(unittest.TestCase):
    def _text(self):
        bits = mod.bits(1.0)
        result, payload = mod.classify(True, 1.0, 1.0, 0.5, False, 1.0)
        row = "\t".join(["1", str(bits), str(bits),
                         str(mod.bits(0.5)), "0", str(bits),
                         result, payload])
        header = "\t".join(["found", "numerator_bits",
                            "denominator_bits", "threshold_bits",
                            "flag", "age_bits", "result", "payload"])
        return header + "\n" + "\n".join([row] * mod.EXPECTED_CASES) + "\n"
    def test_respelled_and_extra_column_refuse(self):
        text = self._text()
        bits = str(mod.bits(1.0))
        for mutated in (text.replace(bits, " " + bits + " ", 1),
                        text.replace(bits, "+" + bits, 1),
                        text.replace("\n", "\tEXTRA\n", 1)):
            with self.assertRaises(ValueError):
                mod.verify_cases(mutated)
    def test_canonical_control(self):
        self.assertEqual(mod.verify_cases(self._text()),
                         mod.EXPECTED_CASES)
if __name__ == "__main__":
    unittest.main()
