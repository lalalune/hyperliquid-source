"""RE-009 #3923. Collection of the validator L1 votes that became ready in node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec25-vote-collector"
SPEC = importlib.util.spec_from_file_location("vote_collector_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class VoteCollector115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.base.Node()
        cls.windows = proof.base.registry_labels()
        cls.bodies = proof.stored()

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_records_and_shard_follow_from_the_bodies(self):
        raw, doc, shard = proof.assemble(self.node, self.windows, self.bodies)
        self.assertEqual(raw, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(doc, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(shard, proof.step.compiler_shard(proof.SHARD, PACKET.name))

    def test_every_unmasked_byte_is_equal(self):
        for part, body in zip(proof.PARTS, self.bodies):
            masked = {i for r in body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            target = self.node.read(part.START, part.SIZE)
            self.assertEqual([i for i, c in enumerate(body["code"]) if c != target[i] and i not in masked], [])

    def test_only_the_closure_is_credited_as_first_party(self):
        rows = json.loads(proof.SHARD.read_text())["windows"]
        self.assertEqual([(r["start"], r.get("dependency")) for r in rows],
                         [(0x5B94490, "rust-alloc"), (0x5B8B5A0, "rust-alloc"), (0x50EE500, None)])

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.bodies)
        self.assertEqual(log.getvalue().count("rejected:"), 13)

    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec25-vote-collector/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
