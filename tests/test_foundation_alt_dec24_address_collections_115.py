"Offline checks of RE-001-node115-alt-dec24-address-collections."
import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec24-address-collections"
spec = importlib.util.spec_from_file_location("alt_dec24_collections", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec24AddressCollections(unittest.TestCase):
    def test_replay_and_controls(self):
        node = verify.Node()
        record, functions = verify.load()
        verify.replay(node, record, functions)
        self.assertEqual(sum(m["bytes"] for m in record["models"]), 1126)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.controls(node), 11)

    def test_shard(self):
        record, _ = verify.load()
        live = json.loads(verify.SHARD.read_text())
        live["windows"] = [w.get("prior_candidate") or w for w in live["windows"]]
        self.assertEqual(live, verify.shard(record))

    def test_no_registry_dependency(self):
        for lock in sorted((PACKET / "harness").rglob("Cargo.lock")):
            self.assertNotIn("registry+", lock.read_text())


if __name__ == "__main__":
    unittest.main()
