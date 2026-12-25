"Offline checks of RE-001-node115-alt-dec24-profiled-locks."
import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec24-profiled-locks"
spec = importlib.util.spec_from_file_location("alt_dec24_locks", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec24ProfiledLocks(unittest.TestCase):
    def test_replay_and_controls(self):
        node = verify.Node()
        record, functions = verify.load()
        verify.replay(node, record, functions)
        self.assertEqual(sum(m["bytes"] for m in record["models"]), 3349)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.controls(node), 21)

    def test_shard(self):
        record, _ = verify.load()
        live = json.loads(verify.SHARD.read_text())
        live["windows"] = [w.get("prior_candidate") or w for w in live["windows"]]
        self.assertEqual(live, verify.shard(record))

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
