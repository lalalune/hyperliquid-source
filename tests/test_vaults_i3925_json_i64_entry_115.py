"""Tests for RE-001-i3925-vaults-json-i64-entry (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-json-i64-entry"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


class VaultsJsonI64EntryTests(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'})
        lines = (PACKET / "MANIFEST.sha256").read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertGreaterEqual(len(entries), 8)
        for digest, rel in entries:
            rel = rel.strip().lstrip("*")
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn("forbid(unsafe_code)", (PACKET / "harness/src/main.rs").read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn("1 FDEs relocation-qualified, 396 B, 36 relocation bytes, 0 non-relocation differences", out)
        self.assertIn("masked occurrences in .text: [\"0x159b710\", \"0x159c8b0\", \"0x2ebf720\"]".replace(chr(34), chr(39)), out)
        self.assertIn("unclaimed masked occurrence 0x159b710", out)
        self.assertIn("unclaimed masked occurrence 0x2ebf720", out)
        self.assertIn("0x1599120", out)

    def test_registered(self):
        reg = bp.load_registry(ROOT)
        doc = json.loads((PACKET / "records.json").read_text())
        recs = doc["records"]
        self.assertEqual([r["start_va"] for r in recs], ["0x159c8b0"])
        self.assertEqual(sum(r["size"] for r in recs), 396)
        self.assertEqual(recs[0]["callee_checks"][1]["destination"], "0x1599120")
        for rec in recs:
            self.assertTrue(all(c["masked_equal"] for c in rec["callee_checks"]))
            ws = [w for w in reg["windows"] if w["id"] == rec["id"]]
            self.assertEqual(len(ws), 1)
            w = ws[0]
            self.assertEqual((w["start"], w["end"], w["component"]), (rec["start"], rec["end"], "foundation"))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            overlap = [o["id"] for o in reg["windows"]
                       if o["id"] != w["id"] and o["start"] < w["end"] and w["start"] < o["end"]]
            self.assertEqual(overlap, [])
        twins = [w["id"] for w in reg["windows"] if w["start"] in (0x159B710, 0x2EBF720)]
        self.assertEqual(sorted(twins), ["node115-i3925-vaults-json-u64-entry-159b710",
                                         "node115-i3925-vaults-json-u64-entry-2ebf720"])


if __name__ == "__main__":
    unittest.main()
