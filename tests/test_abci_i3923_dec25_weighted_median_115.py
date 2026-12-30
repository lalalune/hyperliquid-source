"""RE-009 #3923. Stake-weighted median of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec25-weighted-median"
SPEC = importlib.util.spec_from_file_location("weighted_median_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)
proof = proof.step


class WeightedMedian115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.base.Node()
        cls.windows = proof.base.registry_labels()
        cls.body = proof.stored()

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_records_and_shard_follow_from_the_body(self):
        raw, doc, shard = proof.assemble(self.node, self.windows, self.body)
        self.assertEqual(raw, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(doc, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(shard, proof.compiler_shard(proof.SHARD, PACKET.name))

    def test_every_unmasked_byte_is_equal(self):
        masked = {i for r in self.body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(len(masked), 4 * 20)
        target = self.node.read(proof.START, proof.SIZE)
        self.assertEqual([i for i, c in enumerate(self.body["code"]) if c != target[i] and i not in masked], [])

    def test_the_overflow_report_names_the_quantity_module(self):
        links = json.loads((PACKET / "records.json").read_text())["records"][0]["links"]
        self.assertEqual([r["location"] for r in links if "location" in r], [0x6487460] * 2)  # loaded again after the report

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.body)
        self.assertEqual(log.getvalue().count("rejected:"), 12)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec25-weighted-median/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'probe/quantities/Cargo.toml', 'probe/quantities/lib.rs', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
