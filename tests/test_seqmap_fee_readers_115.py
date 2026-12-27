"""Recheck RE-005-i3912-seqmap-fee-readers against node #115 and its registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-005-i3912-seqmap-fee-readers"


class TestSeqmapFeeReaders115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-seqmap-fee-readers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'builds.tsv', 'census.json', 'census.py', 'fee.patch', 'neg.py', 'negatives.log', 'offline.log', 'symdiff.py', 'windows.tsv'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)

    def test_bodies_and_controls(self):
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("target binary not present")
        out = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.replace("\n", " rebuilt\n"), (PKT / "offline.log").read_text())

    def test_registry_rows(self):
        doc = json.loads((PKT / "census.json").read_text())
        rows = {w["start"]: w for w in json.loads(
            (ROOT / "research/byte-windows/seqmap-fee-readers.json").read_text())["windows"]}
        self.assertLessEqual(rows.keys(), {w["start"] for w in doc["windows"]})
        for w in doc["windows"]:
            if w["start"] in rows:
                row = rows[w["start"]]
                orig = row.get("prior_candidate") or row
                self.assertEqual((orig["end"], orig["source"]["body_sha256"]), (w["end"], w["body_sha256"]))


if __name__ == "__main__":
    unittest.main()
