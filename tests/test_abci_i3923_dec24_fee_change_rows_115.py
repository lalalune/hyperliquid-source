"""RE-009 #3923. Parallel fee change rows of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec24-fee-change-rows"
SPEC = importlib.util.spec_from_file_location("fee_change_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class FeeChangeRows115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.base.Node()
        cls.windows = proof.base.registry_labels()
        cls.body = proof.stored()

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_records_and_shard_follow_from_the_bodies(self):
        raw, doc, shard = proof.assemble(self.node, self.windows, self.body)
        self.assertEqual(raw, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(doc, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(shard, proof.compiler_shard(proof.SHARD, PACKET.name))

    def test_every_unmasked_byte_is_equal(self):
        masked = {i for r in self.body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        target = self.node.read(proof.START, proof.SIZE)
        self.assertEqual([i for i, c in enumerate(self.body["code"]) if c != target[i] and i not in masked], [])
        self.assertEqual(len(masked), 4 * 21)

    def test_projection_and_worker_entry_are_reached(self):
        links = json.loads((PACKET / "records.json").read_text())["records"][0]["links"]
        reached = {x["offset"]: x.get("function") for x in links}
        self.assertEqual((reached[0x164], reached[0x3E5]), (0x54C2AF0, 0x59EF310))

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.body)
        self.assertEqual(log.getvalue().count("rejected:"), 13)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec24-fee-change-rows/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/fees/Cargo.toml', 'probe/fees/lib.rs', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
