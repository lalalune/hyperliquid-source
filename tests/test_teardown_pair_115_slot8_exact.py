"""Exact slot8_zero controls for tools/teardown_pair_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "teardown_pair_115", ROOT / "tools" / "teardown_pair_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Slot8ExactTests(unittest.TestCase):
    def test_truthiness_spellings_refuse_before_any_leaf(self):
        m = load()
        for spelling in ("false", "true", 1, 0, None, [], [0]):
            shared = {0: 0x1000, 0x10: 0x1010}
            cleared = {0: 1, 0x190: 5, 0x198: 9}
            deletes = []
            with self.subTest(spelling=repr(spelling)):
                with self.assertRaisesRegex(ValueError, "exact bool"):
                    m.landing_sequence(shared, cleared, spelling, deletes)
                # Refused before the first leaf: nothing recorded,
                # neither object touched.
                self.assertEqual(deletes, [])
                self.assertEqual(shared, {0: 0x1000, 0x10: 0x1010})
                self.assertEqual(cleared, {0: 1, 0x190: 5, 0x198: 9})
        # Exact bools still run both arms.
        shared = {0: 0x1000, 0x10: 0x1010}
        cleared = {0: 1, 0x190: 5, 0x198: 9}
        deletes = []
        m.landing_sequence(shared, cleared, True, deletes)
        self.assertEqual(deletes, [(0x1000, 16), (0x1000, 16)])
        self.assertEqual(cleared, {0: 0, 0x190: 5, 0x198: 5})
        deletes = []
        m.landing_sequence(shared, cleared, False, deletes)
        self.assertEqual(deletes, [(0x1000, 16)])


if __name__ == "__main__":
    unittest.main()
