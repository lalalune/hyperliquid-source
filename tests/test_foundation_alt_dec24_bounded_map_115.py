"Offline checks of RE-001-node115-alt-dec24-bounded-map."
import importlib.util
import json
import unittest
from unittest.mock import patch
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

    def test_shard_rejects_reordering_and_invalid_placement(self):
        census = json.loads((PACKET / "census.json").read_bytes())
        live = json.loads(verify.SHARD.read_bytes())
        rows = live["windows"]
        for change in (rows[::-1], [{**rows[0], "end": rows[0]["end"] + 1}, *rows[1:]]):
            with patch.object(verify, "SHARD") as path:
                path.read_bytes.return_value = json.dumps({**live, "windows": change}).encode()
                with self.assertRaises(ValueError):
                    verify.check_shard(census)

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
