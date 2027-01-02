"""RE-009 #3923. LtHash table constructors and row expansion of node #115."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-dec24-lthash-tables"
SPEC = importlib.util.spec_from_file_location("lthash_tables_proof", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class LtHashTables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.Node()
        cls.bodies = proof.stored()

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_records_and_shard_follow_from_the_bodies(self):
        raw, doc, shard = proof.assemble(self.node, self.bodies)
        self.assertEqual(raw, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(doc, json.loads((PACKET / "records.json").read_text(encoding='utf-8')))
        live_shard = json.loads(proof.SHARD.read_text(encoding='utf-8'))
        self.assertEqual(live_shard["schema_version"], shard["schema_version"])
        self.assertEqual(len(live_shard["windows"]), len(shard["windows"]))
        for live_w, want_w in zip(live_shard["windows"], shard["windows"]):
            cur = live_w
            while cur != want_w and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, want_w)
            self.assertEqual((live_w["start"], live_w["end"], live_w["target_body_sha256"]),
                             (want_w["start"], want_w["end"], want_w["target_body_sha256"]))
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]], [b[:2] for b in proof.BODIES])

    def test_callees_are_registered_under_the_requested_names(self):
        proof.check_labels(proof.registry_labels())

    def test_constructors_differ_only_in_scan_and_cleanup(self):
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"][1:]
        reached = [[x.get("function") for x in r["links"]] for r in records]
        different = [i for i, row in enumerate(zip(*reached)) if len(set(row)) > 1]
        self.assertEqual([records[0]["links"][i]["offset"] for i in different], [0xB0, 0x2CE])

    def test_every_unmasked_byte_matters(self):
        for spec in proof.BODIES:
            body = self.bodies[spec[2]]
            masked = {i for r in body["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            target = self.node.read(spec[0], spec[1] - spec[0])
            self.assertEqual([i for i, (a, b) in enumerate(zip(body["code"], target)) if a != b and i not in masked], [])

    def test_corruption_controls(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            proof.controls(self.node, self.bodies)
        self.assertEqual(log.getvalue().count("rejected:"), 11)

    def test_manifest_covers_the_packet_and_no_registry_is_used(self):
        rows = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(rows), files)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertFalse([f for f in files if f.endswith("Cargo.lock")])


if __name__ == "__main__":
    unittest.main()
