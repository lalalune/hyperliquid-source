"""RE-001-node115-gate-review-s4: manifest holds, review.json rebuilds from its pinned inputs, and no gate is marked ready."""
import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-node115-gate-review-s4'


class GateReviewS4(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-gate-review-s4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'review.json', 'review.py', 'run.sh'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_verify(self):
        out = subprocess.run([sys.executable, '-B', str(PKT / 'review.py'), '--verify'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-1500:])

    def test_recorded_review(self):
        d = json.loads((PKT / 'review.json').read_text())
        self.assertEqual(len(d['components']), 23)
        for r in d['components']:
            self.assertEqual(r['ready_for_identity_decision'], not r['blockers'])
            self.assertFalse(r['ready_for_identity_decision'], r['component'])
        self.assertIn(hashlib.sha256((PKT / 'review.json').read_bytes()).hexdigest(), (PKT / 'offline.log').read_text())


if __name__ == '__main__':
    unittest.main()
