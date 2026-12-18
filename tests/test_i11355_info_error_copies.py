"""#11355 Info cleanup copies: target bytes, fields, exclusions and accounting."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-i11355-info-error-copies"
BASE = ROOT / "research/work-items/RE-001-node115-exact-copy-registration"
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
import search  # noqa: E402

PREFIX = "node115-i11355-info-"
EXPECTED_STARTS = [0x2AB9DB0, 0x2DFD080, 0x5B20920, 0x5BDD8A0]
EXPECTED_ENDS = [0x2AB9F34, 0x2DFD204, 0x5B20AA4, 0x5BDDA24]
EXPECTED_RAW = [366, 366, 360, 360]
EXPECTED_HASHES = [
    "a309f141dfb3a0311b1f5d395d772a0fdd257e2e1ba94f31018f96e36b4df68c",
    "630bcde0e5488b9ad2bfd3036d68e4cfc97e8d28508aab2871dce1100933224d",
    "2d2c423886f4b3e5de4d6220266258b3829a5bdbd708942f6fc827f98e9b228c",
    "bbbcc385bce5db2b9ceebc1901bf52f74b4f501fccaa2f365b90a4a9abdf633b",
]
EXPECTED_FIELDS = [(21, 2), (62, 9), (76, 4), (174, 9), (316, 9), (329, 4), (376, 9), (384, 4)]


class I11355InfoErrorCopies(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        search.HERE = PACKET
        records, controls = search.check("strict")
        self.assertEqual(records, 4)
        self.assertGreaterEqual(controls, records)

    def test_summary_source_and_every_relocation(self):
        doc = json.loads((PACKET / "strict.json").read_text())
        self.assertEqual(doc["target_sha256"], search.SHA)
        self.assertEqual(doc["base_revision"], "25197b1045c91985da0fd948ab9a7e0a25d019f9")
        self.assertEqual(doc["selected_origin"], "node115-info-error-cleanup-29ef330")
        self.assertEqual(doc["depth"], 6)
        self.assertEqual(doc["summary"]["windows"], 4)
        self.assertEqual(doc["summary"]["bytes"], 1552)
        self.assertEqual(doc["summary"]["raw_equal_bytes"], 1452)
        self.assertEqual(doc["summary"]["raw_equal_windows"], 0)
        self.assertEqual([r["start"] for r in doc["records"]], EXPECTED_STARTS)
        self.assertEqual([r["end"] for r in doc["records"]], EXPECTED_ENDS)
        self.assertEqual([r["raw_equal_bytes"] for r in doc["records"]], EXPECTED_RAW)
        self.assertEqual([r["target_body_sha256"] for r in doc["records"]], EXPECTED_HASHES)
        self.assertEqual([r["component"] for r in doc["records"]], ["evm-rpc", "info-api", "info-api", "info-api"])
        self.assertEqual([r["owner_rule"] for r in doc["records"]], ["callers", "inherited", "inherited", "inherited"])
        for r in doc["records"]:
            self.assertEqual(r["bytes"], 388)
            self.assertEqual(r["non_relocation_bytes"], 356)
            self.assertEqual(r["equal_non_relocation_bytes"], 356)
            self.assertEqual(r["relocation_bytes"], 32)
            self.assertTrue(r["relocation_qualified"])
            self.assertFalse(r["origin_reused"])
            self.assertEqual(r["source"], {
                "path": "research/work-items/RE-012-info-error-cleanup-115/bodies.bin",
                "encoding": "binary", "offset": 488,
                "body_sha256": "42339a772e179d04fc388cc3081b1323db607c0f3a5db7c75d4c60163a4d5f9a",
                "length": 388,
            })
            self.assertEqual([(x["offset"], x["kind"]) for x in r["relocations"]], EXPECTED_FIELDS)
            self.assertTrue(all(x["width"] == 4 and x["addend"] == -4 and x["filled_in_source"] for x in r["relocations"]))
            self.assertEqual(len(r["referents"]), 8)

    def test_scan_preserves_nonmatches_without_credit(self):
        scan = json.loads((PACKET / "scan.json").read_text())
        self.assertEqual(scan["strict_candidates"], 882)
        self.assertEqual(scan["differing_candidates_uncredited"], 1217)
        self.assertEqual(scan["rejected_candidates_uncredited"], 44)
        self.assertEqual(scan["eligible_strict_after_exclusions"], 18)
        self.assertEqual(scan["eligible_strict_bytes_after_exclusions"], 18197)
        self.assertEqual(scan["excluded_strict"], {
            "credited_overlap": 820, "open_pr_address": 1, "open_pr_origin_address": 43,
        })
        self.assertEqual(scan["selected_windows"], 4)
        self.assertEqual(sum(x["windows"] for x in scan["unselected_eligible_uncredited"]), 14)
        exclusions = scan["open_pr_exclusions"]
        self.assertEqual(len(exclusions["open_prs"]), 17)
        self.assertEqual(exclusions["open_pr_addresses"], 43855)
        self.assertEqual(exclusions["open_pr_changed_files"], 283)
        self.assertEqual(len({p["head"] for p in exclusions["open_prs"]}), 17)

    def test_registry_matches_records_without_duplicate_credit(self):
        doc = json.loads((PACKET / "strict.json").read_text())
        rel = f"{PACKET.relative_to(ROOT).as_posix()}/strict.json"
        registry = search.load_registry(ROOT)
        self.assertEqual(registry["evidence_sha256"][rel], hashlib.sha256((PACKET / "strict.json").read_bytes()).hexdigest())
        node = [w for w in registry["windows"] if w["target"] == "node115"]
        mine = [w for w in node if w["id"].startswith(PREFIX)]
        self.assertEqual(len(mine), 4)
        self.assertEqual(len({w["id"] for w in node}), len(node))
        for i, (r, w) in enumerate(zip(doc["records"], mine)):
            self.assertEqual(w["id"], f"{PREFIX}{r['start']:x}")
            for key in ("start", "end", "component", "target_body_sha256", "source"):
                self.assertEqual(w[key], r[key], w["id"])
            self.assertEqual(w["relocations"], {"path": rel, "pointer": ["records", i, "relocations"]})
            self.assertEqual(w["label"], search.label(r, "strict"))
            for other in node:
                if other is w or other.get("comparison_mode") == "extent-mismatch":
                    continue
                self.assertTrue(w["end"] <= other["start"] or other["end"] <= w["start"], (w["id"], other["id"]))


if __name__ == "__main__":
    unittest.main()
