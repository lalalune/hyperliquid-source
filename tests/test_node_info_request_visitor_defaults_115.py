"""Verification and negative controls for RE-012-i3929-node-info-request-visitor-defaults (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-012-i3929-node-info-request-visitor-defaults"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402
from replaced_rows import packet_rows  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i3929_nirvd_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class NodeInfoRequestVisitorDefaults115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, _, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)
        cls.rel = cls.mod.relative_map(cls.target)

    def tbody(self, s, e):
        t = self.text
        return self.target[t["offset"] + s - t["address"]: t["offset"] + e - t["address"]]

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual({rel.strip().lstrip('*') for _, rel in entries}, {'bodies.bin', 'census.json', 'census.py', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/lib/Cargo.toml', 'harness/lib/src/lib.rs', 'offline.log', 'README.md'})
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_archive_requires_exact_registered_input(self):
        data = (ROOT / self.mod.WAVE1 / "previous.json").read_bytes()
        self.assertEqual(_sha(data), self.mod.WAVE1_ARCHIVE_SHA)
        archived = {x["id"]: x for x in json.loads(data)["entries"]}
        # Relocation packets replaced the wave 1 rows later. Read those rows; each replacement must equal node #115.
        rows = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"] in archived]
        live = {w["id"]: w for w in packet_rows(ROOT, rows, self.mod.WAVE1.split("/")[2])}
        records = self.doc["records"]
        inputs = self.mod.build_delta(records, self.doc["bodies_sha256"],
                                      _sha((PACKET / "census.json").read_bytes()))["windows"]
        check = self.mod.repeats_wave1_input
        for original, r in zip(inputs, records):
            row, owner = archived[r["id"]], live[r["id"]]
            rel = r["relocations"]
            self.assertTrue(check(row, owner, original, rel))
            for altered in (dict(row, id="other"), dict(row, end=row["end"] + 1),
                            dict(row, relocations=rel[1:]), dict(row, group="other"),
                            dict(row, source=dict(row["source"], offset=-1)),
                            dict(row, source=dict(row["source"], body_sha256="0" * 64))):
                self.assertFalse(check(altered, owner, original, rel))
            for altered in (dict(owner, prior_candidate=None), dict(owner, target="other"),
                            dict(owner, evidence="elsewhere"), dict(owner, component="other"),
                            dict(owner, target_body_sha256="0" * 64)):
                self.assertFalse(check(row, altered, original, rel))

    def test_counts(self):
        recs = self.doc["records"]
        self.assertEqual(len(recs), 123)
        self.assertEqual(sum(r["bytes"] for r in recs), 14104)
        self.assertEqual(self.doc["by_method"], {"visit_byte_buf": 41, "visit_newtype_struct": 41, "visit_some": 41})
        self.assertEqual(self.doc["variants"], 41)
        self.assertEqual(self.doc["raw_equal_windows"], 0)
        per = {}
        for r in recs:
            per.setdefault(r["variant"], set()).add(r["method"])
        self.assertTrue(all(len(v) == 3 for v in per.values()))

    def test_harness_is_safe_rust(self):
        for rel in ("harness/lib/src/lib.rs", "harness/bin/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)

    def test_flipped_unmasked_byte_fails(self):
        for r in self.doc["records"][:: 20]:
            body = bytearray(self.bodies[r["source_offset"]: r["source_offset"] + r["source_body_len"]])
            masked = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + 4)}
            k = next(i for i in range(len(body)) if i not in masked)
            body[k] ^= 0xFF
            res = byte_progress.compare(bytes(body), self.tbody(r["start"], r["end"]), r["relocations"])
            self.assertFalse(res["relocation_qualified"])

    def test_owner_gate_rejects_other_visitor(self):
        r = next(x for x in self.doc["records"] if x["method"] == "visit_byte_buf")
        body = self.bodies[r["source_offset"]: r["source_offset"] + r["source_body_len"]]
        other_start = 0x2713AE0
        other = self.tbody(other_start, other_start + len(body))
        self.assertFalse(byte_progress.compare(body, other, r["relocations"])["relocation_qualified"])
        self.assertIsNone(self.mod.variant_of(self.target, self.rel, other_start, other, r["relocations"]))

    def test_registered_windows(self):
        bw = byte_progress.load_registry(ROOT)
        rows = [w for w in bw["windows"] if w["id"].startswith(self.mod.WINDOW_PREFIX)]
        self.assertEqual(len(rows), 123)
        self.assertTrue(all(w["component"] == "info-api" for w in rows))
        self.assertEqual({(w["start"], w["end"]) for w in rows},
                         {(r["start"], r["end"]) for r in self.doc["records"]})


if __name__ == "__main__":
    unittest.main()
