"""RE-006 #3911: the latency observer constructor equals #115 outside bound relocations, and changes are rejected."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-006-i3911-transport-dec24-observer-constructor"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_observer_constructor", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class ObserverConstructor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = mod.Native()
        cls.body, cls.refs, cls.literals = mod.load()

    def test_body_matches_with_bound_edges(self):
        self.native.facts()
        result = mod.verify_body(self.native.body, self.body, self.refs)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        mod.verify_literals(self.native.im, self.literals)

    def test_corruption_is_rejected(self):
        self.assertGreater(mod.self_test(self.native, self.body, self.refs, self.literals), 909)

    def test_lockfile_has_no_registry_packages(self):
        self.assertNotIn("registry+", (PACKET / "source/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
