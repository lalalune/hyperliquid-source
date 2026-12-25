"Offline checks of RE-001-node115-alt-dec24-profiled-map-reads."
import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec24-profiled-map-reads"
spec = importlib.util.spec_from_file_location("alt_dec24_map_reads", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec24ProfiledMapReads(unittest.TestCase):
    def test_replay_and_controls(self):
        node = verify.Node()
        record, functions = verify.load()
        verify.replay(node, record, functions)
        self.assertEqual(sum(m["bytes"] for m in record["models"]), 4420)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.controls(node), 14)

    def test_shard(self):
        record, _ = verify.load()
        self.assertEqual(json.loads(verify.SHARD.read_text()), verify.shard(record))

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
