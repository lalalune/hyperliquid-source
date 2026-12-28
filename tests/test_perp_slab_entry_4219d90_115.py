"""Tests for the RE-006 #3915 Perp slab JSON Entry<BookOrder> reader (0x4219d90)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-perp-slab-entry-4219d90"
SHARD = ROOT / "research/byte-windows/orderbook-perp-slab-entry-4219d90-115.json"
INDEX = ROOT / "research/byte-windows.json"
TARGET = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as ev_text


class PerpSlabEntry4219d90Test(unittest.TestCase):
    def test_manifest_complete_and_valid(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()]
        self.assertEqual(files, {name for _, name in rows})
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_unlinked_body_and_registry_record(self):
        doc = json.loads((PACKET / "records.json").read_bytes())
        (record,) = doc["records"]
        (row,) = json.loads(SHARD.read_bytes())["windows"]
        index = json.loads(INDEX.read_bytes())
        body = (PACKET / "bodies.bin").read_bytes()

        self.assertEqual((row["start"], row["end"]), (0x4219D90, 0x421A13B))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["component"], "orderbook")
        self.assertNotIn("dependency", row)
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 939)
        self.assertEqual(record["source_offset"], row["source"]["offset"])
        self.assertEqual(record["source_length"], row["source"]["length"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), row["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], row["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 834)
        self.assertEqual(record["non_relocation_bytes"], 831)
        self.assertEqual(record["unwind_status"], "equal")
        self.assertEqual(row["unwind"], record["unwind"])
        self.assertEqual(row["unwind"]["result"], "equal")
        self.assertEqual(record["lsda_va"], 0x332B90)
        self.assertEqual(len(doc["field_names"]), 20)
        self.assertEqual(len(record["relocations"]), 27)
        self.assertEqual(
            [sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
            [8, 11, 8],
        )

        last = 0
        for rel in record["relocations"]:
            p = rel["offset"]
            self.assertGreaterEqual(p, last)
            self.assertEqual((rel["width"], rel["addend"]), (4, -4))
            self.assertEqual(body[p : p + 4], bytes(4))
            last = p + 4

        shard_rel = "research/byte-windows/orderbook-perp-slab-entry-4219d90-115.json"
        rec_rel = "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/records.json"
        self.assertIn(shard_rel, index["shards"])
        self.assertEqual(
            index["evidence_sha256"][shard_rel],
            hashlib.sha256(SHARD.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            index["evidence_sha256"][rec_rel],
            hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest(),
        )

    def test_recorded_offline_log_and_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("Offline clean build pass 1 matches saved record", log)
        self.assertIn("Offline clean build pass 2 matches saved record", log)
        self.assertIn("Dual clean offline builds identical (pass A == pass B)", log)
        self.assertEqual(log.count("Unwind equal"), 2)
        self.assertIn("NEGATIVE no_book_order_drop 893 bytes, rejected", log)
        self.assertIn("NEGATIVE no_error_drop 939 bytes, rejected", log)
        self.assertIn("NEGATIVE export_single", log)
        self.assertIn("NEGATIVE narrow", log)
        self.assertIn("8 non-relocation bit flips, 27 displacement flips", log)

    def test_committed_evidence_text_zero_faults(self):
        for rel in (
            "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/README.md",
            "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/records.json",
            "research/work-items/RE-006-i3915-perp-slab-entry-4219d90/offline.log",
            "research/byte-windows/orderbook-perp-slab-entry-4219d90-115.json",
        ):
            _, fault = ev_text.examine(ROOT / rel)
            self.assertIsNone(fault, f"Evidence text fault in {rel}: {fault}")

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_verify_and_register_check(self):
        p1 = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertIn("831 non-relocation bytes equal (834/939 raw-equal)", p1.stdout)
        self.assertIn("27 displacement flips", p1.stdout)

        p2 = subprocess.run(
            [sys.executable, "-B", str(PACKET / "register.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertIn("0 overlaps", p2.stdout)


if __name__ == "__main__":
    unittest.main()
