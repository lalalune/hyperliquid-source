"Offline checks of RE-012-i3927-node-runtime-1226-peers."
import contextlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-node-runtime-1226-peers"
spec = importlib.util.spec_from_file_location("node_runtime_1226_peers", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


@unittest.skipUnless(verify.ELF.exists(), "node #115 is not present")
class NodeRuntimePeers(unittest.TestCase):
    def test_replay_and_controls(self):
        node = verify.Node()
        record, functions = verify.load()
        verify.replay(node, record, functions)
        self.assertEqual(sum(m["bytes"] for m in record["models"]), 2192)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify.controls(node), 24)

    def test_shard(self):
        record, _ = verify.load()
        live = {w["id"]: w.get("prior_candidate", w) for w in json.loads(verify.SHARD.read_text())["windows"]}
        for row in verify.shard(record):
            self.assertEqual(live[row["id"]], row)

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
