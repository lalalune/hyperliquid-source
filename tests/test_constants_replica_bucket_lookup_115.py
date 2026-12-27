"""RE-015 (#3909): node #115 STATIC_CONFIG consumer 0x154aa00 (name-gated replica-bucket lookup) checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-replica-bucket-lookup"
_SPEC = importlib.util.spec_from_file_location("re015_replica_bucket_lookup_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-constants-replica-bucket-lookup-154aa00"


class ReplicaBucketLookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/secrets/Cargo.toml', 'harness/secrets/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'})
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)
        self.assertFalse((PACKET / "linked.bin").exists())

    def test_function_identity(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x154aa00", "0x154abe3", 483))
        self.assertTrue(f["masked_equal"])
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual(f["operands"], 18)
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"]), (11, 439))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(sorted({r["kind"] for r in self.rec["relocations"]}), [2, 9])
        regions = [r["region"] for r in self.rec["operands"]]
        self.assertEqual((regions.count("got"), regions.count("data"), regions.count("text"), regions.count("internal"), regions.count("plt")), (7, 4, 0, 7, 0))

    def test_operand_anchors(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertTrue(any("STATIC_CONFIG 0x64f06c0" in c for c in checks))
        self.assertTrue(any("api_secrets LazyLock cell 0x64f0210" in c for c in checks))
        self.assertTrue(any("callbacks 0x154d160,0x1543f50" in c for c in checks))
        self.assertTrue(any("dynamic import memcpy" in c for c in checks))

    def test_offline_log(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("masked_equal=True operands=18 relocation_fields=11 raw_equal_bytes=439 relocation_qualified=True", log)
        self.assertIn("check: records.json reproduces", log)

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["component"], "foundation")
        self.assertEqual((hits[0]["start"], hits[0]["end"]), (verify.FN_VA, verify.FN_END))
        self.assertEqual(hits[0]["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(hits[0]["source"]["path"], "research/work-items/RE-015-node115-replica-bucket-lookup/ours.bin")
        self.assertEqual(hits[0]["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(hits[0]["relocations"], {"path": "research/work-items/RE-015-node115-replica-bucket-lookup/records.json", "pointer": ["relocations"]})


if __name__ == "__main__":
    unittest.main()
