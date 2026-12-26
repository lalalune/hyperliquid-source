"""RE-001 #11355: review of the RE-004 rule (h) retire verdicts (research/work-items/RE-001-node115-rule-h-retire-review)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-rule-h-retire-review"


class RuleHRetireReview115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip() for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'verify.py', 'review.json', 'offline.log'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), digest, name)

    def test_review_reproduces(self):
        tmp = ROOT / "work"
        tmp.mkdir(exist_ok=True)
        out_json = tmp / "rule-h-retire-review.json"
        run = subprocess.run([sys.executable, str(PKT / "verify.py"), "--json", str(out_json)],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout[-3000:] + run.stderr[-2000:])
        self.assertIn("FAILURES 0", run.stdout)
        got = json.loads(out_json.read_text())
        out_json.unlink()
        want = json.loads((PKT / "review.json").read_text())
        self.assertEqual(got["summary"], want["summary"])
        self.assertEqual(want["summary"]["false_negative"], ["0x41fbd60", "0x4d61a50"])
        self.assertEqual(want["summary"]["confirmed_different"], 36)


if __name__ == "__main__":
    unittest.main()
