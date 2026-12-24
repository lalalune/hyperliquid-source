"""RE-006 #3911: the TcpClient connect and write polls equal #115 outside bound relocations, and changes are rejected."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-006-i3911-transport-dec24-tcp-client-polls"
SPEC = importlib.util.spec_from_file_location("transport_i3911_dec24_tcp_client_polls", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class TcpClientPolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = mod.Native()
        cls.records = list(mod.load())

    def test_bodies_match_with_bound_operands(self):
        self.native.facts()
        self.assertEqual([(start, len(body)) for start, body, _, _ in self.records], [(0x5ab2680, 2009), (0x5ab2e60, 3053)])
        for start, body, refs, constants in self.records:
            result, forward = mod.verify_body(self.native, start, self.native.bodies[start], body, refs)
            self.assertEqual(result["non_relocation_difference_offsets"], [])
            mod.verify_constants(self.native, start, forward, constants)

    def test_corruption_is_rejected(self):
        for start, body, refs, constants in self.records:
            self.assertGreater(mod.self_test(self.native, start, body, refs, constants), 1500)

    def test_lockfile_has_no_registry_packages(self):
        self.assertNotIn("registry+", (PACKET / "source/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
