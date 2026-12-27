import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-unwind-records"


class RiskUnwindRecords115Tests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-unwind-records/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'collect.py', 'hook.py', 'offline.log', 'packets-more.txt', 'packets-more2.txt', 'packets-more3.txt', 'packets.txt', 'records.json', 'results.tsv', 'unwind.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_reproduce_results(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "unwind.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn(" 0 disagreements; ", out.stdout)
        self.assertIn("is detected", out.stdout)


if __name__ == "__main__":
    unittest.main()
