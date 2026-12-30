"""Offline replay of clone_subtree for the validator L1 vote tracker map of node 115 (issue 11390)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vote-tracker-clone-subtree"
REL = PACKET.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/rust-alloc-p01-vote-tracker-clone.json"
spec = importlib.util.spec_from_file_location("vote_tracker_clone_subtree", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class VoteTrackerCloneSubtree(unittest.TestCase):
    def test_stored_body_replays_against_the_node(self):
        node = verify.Node()
        rec, fs = verify.load()
        verify.replay(node, rec, fs)
        self.assertEqual([(m["address"], m["bytes"]) for m in rec["models"]], [("0x520fa90", 2990)])

    def test_window_follows_from_the_record(self):
        m = json.loads((PACKET / "records.json").read_text())["models"][0]
        (w,) = json.loads(SHARD.read_text())["windows"]
        w = unfilled(w, DEPENDENCY_WAVES)  # the row this packet registered, before a dependency relocation fill
        self.assertEqual((w["start"], w["end"]), (int(m["address"], 16), int(m["end"], 16)))
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256((PACKET / "bodies.bin").read_bytes()).hexdigest())
        self.assertEqual(w["target_body_sha256"], m["target_body_sha256"])

    def test_evidence_digests_are_pinned(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), index["shards"])
        for name in ("bodies.bin", "records.json"):
            digest = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(index["evidence_sha256"][REL + "/" + name], digest)

    def test_manifest_covers_the_packet(self):
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-vote-tracker-clone-subtree/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/agents.rs', 'harness/src/book.rs', 'harness/src/bridge.rs', 'harness/src/exch.rs', 'harness/src/exchange.rs', 'harness/src/locus.rs', 'harness/src/main.rs', 'harness/src/misc.rs', 'harness/src/oracle_hip3.rs', 'harness/src/records.rs', 'harness/src/small.rs', 'harness/src/spot_evm.rs', 'harness/src/trackers.rs', 'harness/src/votes.rs', 'offline.log', 'records.json', 'verify.py'])
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
