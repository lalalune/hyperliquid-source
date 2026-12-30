"""RE-009 #3923. Parallel live-key filters of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec24-live-key-filter"
SPEC = importlib.util.spec_from_file_location("live_key_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class LiveKeyFilter115(unittest.TestCase):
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
        self.assertEqual(shard, json.loads(proof.SHARD.read_text()))

    def test_twins_differ_in_one_offset_and_two_callees(self):
        first, second = (self.bodies[c] for c in ("first", "second"))
        self.assertEqual([i for i, (a, b) in enumerate(zip(first["code"], second["code"])) if a != b], [0x11A, 0x11B])
        records = json.loads((PACKET / "records.json").read_text())["records"]
        reached = [[x.get("function") for x in r["links"]] for r in records]
        different = {(a, b) for a, b in zip(*reached) if a != b}
        chains = proof.PER_COPY
        self.assertEqual(different, {(chains["first"][k], chains["second"][k]) for k in ("value", "in_worker")})

    def test_every_unmasked_byte_matters(self):
        for start, copy in proof.BODIES:
            body = self.bodies[copy]
            masked = {i for r in body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            target = self.node.read(start, proof.SIZE)
            self.assertEqual([i for i, c in enumerate(body["code"]) if c != target[i] and i not in masked], [])

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.bodies)
        self.assertEqual(log.getvalue().count("rejected:"), 12)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec24-live-key-filter/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/ids/Cargo.toml', 'probe/ids/lib.rs', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
