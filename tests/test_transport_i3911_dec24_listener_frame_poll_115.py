"""RE-006 #3911: the listener copy of the TCP frame reader poll equals #115 outside bound relocations, and changes are rejected."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-006-i3911-transport-dec24-listener-frame-poll"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_listener_frame_poll", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class ListenerFramePoll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = mod.Native()
        (cls.record,) = mod.load()

    def test_body_matches_with_bound_operands(self):
        self.native.facts()
        start, body, refs, constants = self.record
        self.assertEqual((start, len(body)), (0x2b788e0, 5454))
        result, forward = mod.verify_body(self.native, start, self.native.bodies[start], body, refs)
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        mod.verify_constants(self.native, start, forward, constants)

    def test_corruption_is_rejected(self):
        self.assertGreater(mod.self_test(self.native, *self.record), 4500)

    def test_lockfile_has_no_registry_packages(self):
        self.assertNotIn("registry+", (PACKET / "source/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
