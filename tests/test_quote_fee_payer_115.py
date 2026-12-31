"""Offline checks of RE-004-node115-quote-fee-payer (0x54e46c0 and 0x54e50b0, #3908)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-quote-fee-payer"
SHARD = ROOT / "research/byte-windows/assets-p02.json"


EXPECTED_MANIFEST_ENTRIES = (
    'README.md',
    'bodies.bin',
    'harness/jemalloc.rs',
    'harness/l1/src/amounts.rs',
    'harness/l1/src/error.rs',
    'harness/l1/src/fee.rs',
    'harness/l1/src/l1_map.rs',
    'harness/l1/src/ledger.rs',
    'harness/l1/src/lib.rs',
    'harness/l1/src/quote.rs',
    'harness/l1/src/spot_meta.rs',
    'harness/top.rs',
    'offline.log',
    'rebuild_match.py',
    'records.json',
    'verify.py',
)


class QuoteFeePayerTest(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*")
                   for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
                   if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES),
            "manifest entries mismatch",
        )
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("rejected: flipped body byte (bytes differ outside relocations)", run.stdout)
        self.assertIn("constants compared: 6", run.stdout)
        self.assertIn("PASS: 2 FDEs, 5082 B compared, 4918 raw-equal, 200 relocation bytes, 0 other differences", run.stdout)

    def test_registered_windows(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([r["start"] for r in records], [0x54E46C0, 0x54E50B0])
        for r in records:
            w, = [w for w in shard if w["start"] < r["end"] and w["end"] > r["start"]]
            self.assertEqual((w["id"], w["start"], w["end"], w["component"]),
                             ("node115-fp-i3908-p02v-%x" % r["start"], r["start"], r["end"], "assets"))
            w, = packet_rows(ROOT, [w], PACKET.name)
            self.assertNotIn("comparison_mode", w)
            self.assertNotIn("unmatched", w["label"])
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_sha256"])


if __name__ == "__main__":
    unittest.main()
