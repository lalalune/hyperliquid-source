"""RE-009 #3923. One step of the vote trackers of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec24-vote-step"
SPEC = importlib.util.spec_from_file_location("vote_step_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class VoteStep115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.base.Node()
        cls.windows = proof.base.registry_labels()
        cls.body = proof.stored()

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_rejects_changed_vote_placement(self):
        from unittest.mock import Mock

        live = json.loads(proof.SHARD.read_text())
        row, = live["windows"]
        for change in ({"end": row["end"] + 1}, {"target_body_sha256": "0" * 64},
                       {"source": {**row["source"], "body_sha256": "0" * 64}},
                       {"prior_candidate": None}):
            path = Mock()
            path.read_bytes.return_value = json.dumps({**live, "windows": [{**row, **change}]}).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                proof.compiler_shard(path, PACKET.name)

    def test_records_and_shard_follow_from_the_body(self):
        raw, doc, shard = proof.assemble(self.node, self.windows, self.body)
        self.assertEqual(raw, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(doc, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(shard, proof.compiler_shard(proof.SHARD, PACKET.name))

    def test_every_unmasked_byte_is_equal(self):
        masked = {i for r in self.body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(len(masked), 4 * 26)
        target = self.node.read(proof.START, proof.SIZE)
        self.assertEqual([i for i, c in enumerate(self.body["code"]) if c != target[i] and i not in masked], [])

    def test_jump_tables_and_exception_table(self):
        self.assertEqual(self.body["arms"], proof.arms_of(self.node))
        self.assertEqual(len(self.body["arms"]), sum(n for _, n in proof.TABLES))

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.body)
        self.assertEqual(log.getvalue().count("rejected:"), 11)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec24-vote-step/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/error.rs', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'probe/map.rs', 'probe/outside.rs', 'probe/rounds.rs', 'probe/vote.rs', 'probe/votes.rs', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
