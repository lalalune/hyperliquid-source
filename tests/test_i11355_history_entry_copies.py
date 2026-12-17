"""#11355 bounded copy wave: exact bytes, registry identity and overlap controls."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-i11355-history-entry-copies"
BASE = ROOT / "research/work-items/RE-001-node115-exact-copy-registration"
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
import search  # noqa: E402

PREFIX = "node115-i11355-hist-"
EXPECTED_STARTS = [0x2CA1810, 0x487A0C0, 0x4C34730, 0x4DFA670, 0x51C6AE0, 0x563C9D0, 0x5A52920]
EXPECTED_ENDS = [0x2CA18E8, 0x487A198, 0x4C34808, 0x4DFA748, 0x51C6BB8, 0x563CAA8, 0x5A529F8]


class I11355HistoryEntryCopies(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        search.HERE = PACKET
        records, controls = search.check("strict")
        self.assertEqual(records, 7)
        self.assertGreaterEqual(controls, records)

    def test_summary_and_rebuilt_source(self):
        doc = json.loads((PACKET / "strict.json").read_text())
        self.assertEqual(doc["target_sha256"], search.SHA)
        self.assertEqual(doc["selected_origin"], "node115-fp-abci-history-entry-cleanup-2dff370")
        self.assertEqual([r["start"] for r in doc["records"]], EXPECTED_STARTS)
        self.assertEqual([r["end"] for r in doc["records"]], EXPECTED_ENDS)
        self.assertEqual(doc["summary"]["windows"], 7)
        self.assertEqual(doc["summary"]["bytes"], 1512)
        self.assertEqual(doc["summary"]["raw_equal_bytes"], 1361)
        self.assertEqual(doc["summary"]["raw_equal_windows"], 0)
        for r in doc["records"]:
            self.assertEqual(r["bytes"], 216)
            self.assertEqual(r["non_relocation_bytes"], 192)
            self.assertEqual(r["equal_non_relocation_bytes"], 192)
            self.assertEqual(r["relocation_bytes"], 24)
            self.assertTrue(r["relocation_qualified"])
            self.assertFalse(r["origin_reused"])
            self.assertEqual(r["source"]["path"], "research/work-items/RE-009-node115-abci-history-entry-cleanup/bodies.bin")
            self.assertEqual(r["source"]["body_sha256"], "ea4bfadc75ed1425e85d82d97b7b9e8cc9928d54fe2cc446a300dc563026f515")
            self.assertEqual(r["component"], "abci")
            self.assertEqual(r["dependency"], "rust-core")
            self.assertEqual(r["owner_rule"], "dependency")

    def test_registry_matches_records_without_duplicate_credit(self):
        doc = json.loads((PACKET / "strict.json").read_text())
        rel = f"{PACKET.relative_to(ROOT).as_posix()}/strict.json"
        registry = search.load_registry(ROOT)
        self.assertEqual(registry["evidence_sha256"][rel], hashlib.sha256((PACKET / "strict.json").read_bytes()).hexdigest())
        node = [w for w in registry["windows"] if w["target"] == "node115"]
        mine = [w for w in node if w["id"].startswith(PREFIX)]
        self.assertEqual(len(mine), 7)
        self.assertEqual(len({w["id"] for w in node}), len(node))
        for i, (r, w) in enumerate(zip(doc["records"], mine)):
            self.assertEqual(w["id"], f"{PREFIX}{r['start']:x}")
            for key in ("start", "end", "component", "target_body_sha256", "source"):
                self.assertEqual(w[key], r[key], w["id"])
            self.assertEqual(w["dependency"], "rust-core")
            self.assertEqual(w["relocations"], {"path": rel, "pointer": ["records", i, "relocations"]})
            self.assertEqual(w["label"], search.label(r, "strict"))
            for other in node:
                if other is w or other.get("comparison_mode") == "extent-mismatch":
                    continue
                self.assertTrue(w["end"] <= other["start"] or other["end"] <= w["start"], (w["id"], other["id"]))


if __name__ == "__main__":
    unittest.main()
