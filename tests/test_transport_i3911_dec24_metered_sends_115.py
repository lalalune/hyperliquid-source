"""RE-006 #3911: the three metered sends equal #115 outside bound relocations, and changes are rejected."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-006-i3911-transport-dec24-metered-sends"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_metered_sends", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class MeteredSends(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = mod.Native()
        _, cls.stored = mod.load()

    def test_bodies_match_with_bound_edges(self):
        self.native.facts()
        for (_, start, size, rows), (body, refs) in zip(mod.CASES, self.stored, strict=True):
            result = mod.verify_body(self.native.im.read(start, size), start, size, rows, body, refs)
            self.assertEqual(result["non_relocation_difference_offsets"], [])

    def test_corruption_is_rejected(self):
        self.assertGreater(mod.self_test(self.native, self.stored), 1371)

    def test_lockfile_has_no_registry_packages(self):
        self.assertNotIn("registry+", (PACKET / "source/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
