"Offline checks of RE-001-node115-alt-dec24-bounded-map."
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec24-bounded-map"
spec = importlib.util.spec_from_file_location("alt_dec24_bounded_map", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec24BoundedMap(unittest.TestCase):
    def test_packet_and_controls(self):
        r = verify.verify_packet(self_test=True)
        self.assertEqual((r["windows"], r["bytes"], r["controls_rejected"]), (3, 2460, 7))

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
