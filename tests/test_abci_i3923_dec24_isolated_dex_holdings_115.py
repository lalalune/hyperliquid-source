"""RE-009 #3923. Parallel holdings on isolated-only dexes of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec24-isolated-dex-holdings"
SPEC = importlib.util.spec_from_file_location("dex_holdings_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class IsolatedDexHoldings115(unittest.TestCase):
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
        self.assertEqual(shard, json.loads(proof.SHARD.read_text()))

    def test_every_unmasked_byte_is_equal_in_both_ranges(self):
        masked = {i for r in self.body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(len(masked), 4 * 36)
        for start in proof.CHAINS:
            target = self.node.read(start, proof.SIZE)
            self.assertEqual([i for i, c in enumerate(self.body["code"]) if c != target[i] and i not in masked], [])

    def test_twins_differ_in_their_worker_only_and_each_is_called_back(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        first, second = ([x.get("function") for x in r["links"]] for r in records)
        self.assertEqual([(a, b) for a, b in zip(first, second) if a != b], [(0x59EE530, 0x59EE920)])
        self.assertEqual([proof.chain(self.node, r["start"]) for r in records], [r["chain"] for r in records])

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.body)
        self.assertEqual(log.getvalue().count("rejected:"), 16)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec24-isolated-dex-holdings/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/l1/Cargo.toml', 'probe/l1/asset/mod.rs', 'probe/l1/asset/pdi.rs', 'probe/l1/deployer.rs', 'probe/l1/lib.rs', 'probe/l1/perp_meta.rs', 'probe/lib.rs', 'records.json', 'verify.py'])
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
