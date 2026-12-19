import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-dependency-copies"
spec = importlib.util.spec_from_file_location("abci_dependency_copies", PACKET / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


@unittest.skipUnless(check.BINARY.is_file(), "node #115 binary not present")
class DependencyCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = check.Image(check.BINARY)

    def test_every_pair_is_equivalent(self):
        for copy, source, n in check.PAIRS + check.CALLEES_CHECKED:
            notes = check.compare(self.img, copy, source, n)
            self.assertFalse([x for x in notes if "differs" in x], hex(copy))

    def test_registry_tags_follow_the_source(self):
        reg = check.registry()
        for copy, source, n in check.PAIRS:
            _, cw = reg[copy]
            _, sw = reg[source]
            self.assertEqual(cw["component"], "abci")
            self.assertTrue(sw.get("dependency"))
            self.assertEqual(cw.get("dependency"), sw["dependency"])
            self.assertEqual(cw["end"] - cw["start"], n)

    def test_unrelated_body_is_rejected(self):
        notes = check.compare(self.img, 0x2930210, 0x24A7460, 19)
        self.assertTrue(notes and "differs" in notes[0])

    def test_main_passes(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self._run(), 0)
        self.assertIn("pairs 8, bytes 1683, failures 0", out.getvalue())

    def _run(self):
        import sys
        argv = sys.argv
        sys.argv = ["check.py"]
        try:
            return check.main()
        finally:
            sys.argv = argv


if __name__ == "__main__":
    unittest.main()
