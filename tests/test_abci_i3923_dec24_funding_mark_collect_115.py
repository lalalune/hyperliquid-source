"""RE-009 #3923. Parallel funding mark collectors of node #115."""
import sys
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
PACKET = ROOT / "research/work-items/RE-009-i3923-abci-dec24-funding-mark-collect"
SPEC = importlib.util.spec_from_file_location("funding_mark_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class FundingMarkCollect115(unittest.TestCase):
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
        live = json.loads(proof.SHARD.read_text())
        live["windows"] = packet_rows(ROOT, live["windows"], PACKET.name)
        self.assertEqual(shard, live)

    def test_each_copy_keeps_its_own_chain(self):
        records = {(r["role"], r["copy"]): r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        for copy, chain in proof.PER_COPY.items():
            self.assertIn(chain["helper"], [x.get("function") for x in records["collect", copy]["links"]])
            self.assertEqual(records["helper", copy]["start"], chain["helper"])
            self.assertIn(chain["in_worker"], [x.get("function") for x in records["helper", copy]["links"]])
        for role in ("collect", "helper"):
            pairs = zip(*([x.get("function") for x in records[role, c]["links"]] for c in ("first", "second")))
            self.assertEqual(sum(a != b for a, b in pairs), 1)

    def test_every_unmasked_byte_matters(self):
        for start, role, copy in proof.BODIES:
            body = self.bodies["%s/%s" % (role, copy)]
            masked = {i for r in body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            target = self.node.read(start, proof.SIZE[role])
            self.assertEqual([i for i, c in enumerate(body["code"]) if c != target[i] and i not in masked], [])

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.windows, self.bodies)
        self.assertEqual(log.getvalue().count("rejected:"), 12)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-dec24-funding-mark-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'probe/px/Cargo.toml', 'probe/px/lib.rs', 'records.json', 'verify.py'])
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("crates.io-index", (PACKET / "probe/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
