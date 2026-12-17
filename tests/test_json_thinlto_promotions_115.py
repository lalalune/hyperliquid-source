"""Replay private ThinLTO symbol renaming against both node #115 JSON reports."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import unittest


PACKETS = Path(__file__).resolve().parents[1] / "research/work-items"
LITERALS = PACKETS / "RE-002-node115-json-expected-literals-link"
PAIRS = PACKETS / "RE-002-node115-json-pair-cleanups-link"
PROMOTIONS = runpy.run_path(str(LITERALS / "promotions.py"))
same_symbol = PROMOTIONS["same_symbol"]
check_report = PROMOTIONS["check_report"]


class ThinLtoPromotions(unittest.TestCase):
    def test_only_complete_private_names(self):
        stem = "_ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$GT$3fmt17h0e3f82b1787e180dE"
        name = stem + ".llvm.3693667032372646016"
        self.assertTrue(same_symbol(name, stem + ".llvm.10587401559940870513"))
        self.assertTrue(same_symbol(stem, stem))
        for bad in ("", ".llvm.", ".llvm.-1", ".llvm.01", ".llvm.1extra",
                    ".llvm.18446744073709551616", ".llvm.1.llvm.2"):
            self.assertFalse(same_symbol(name, stem + bad))
        self.assertFalse(same_symbol(name, name.replace("180dE", "180eE")))
        self.assertFalse(same_symbol("literal.llvm.1", "literal.llvm.2"))

    def test_consistent_renaming_only(self):
        for packet, first, second in (
            (LITERALS, b"10194434059991640153", b"15691468879833116775"),
            (PAIRS, b"12465565710903083220", b"9113773921622053662"),
        ):
            reference = (packet / "linked-comparison.json").read_bytes()
            self.assertGreater(reference.count(first), 1)
            self.assertIn(second, reference)
            changed = reference.replace(first, b"123").replace(second, b"456")
            with redirect_stdout(io.StringIO()) as log:
                check_report(reference, changed)
            self.assertEqual(len(log.getvalue().splitlines()), 2)
            for bad in (reference.replace(first, b"123", 1), reference.replace(first, second),
                        reference.replace(first, b"18446744073709551616"),
                        reference.replace(b".llvm." + first, b""),
                        changed.replace(b'"section": ', b'"section": 1', 1),
                        changed.replace(b'"fields":', b'"fieldz":', 1),
                        changed.replace(b'"source_sha256": "', b'"source_sha256": "0', 1)):
                with self.assertRaises(ValueError):
                    check_report(reference, bad)

    def test_anon_constant_and_mangled_name(self):
        for packet, old, new in (
            (LITERALS, b"0bc517b86568be14e04a3f8fe341a3af.21.", b"0bc517b86568be14e04a3f8fe341a3af.22."),
            (PAIRS, b"17he48d285f1b874baeE", b"17he48d285f1b874badE"),
        ):
            reference = (packet / "linked-comparison.json").read_bytes()
            with self.assertRaises(ValueError):
                check_report(reference, reference.replace(old, new))


if __name__ == "__main__":
    unittest.main()
