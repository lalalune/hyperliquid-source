import hashlib
import json
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-progress-review-2026-12-11'


class ProgressReview20261211(unittest.TestCase):
    def test_verify_record_registry_and_controls(self):
        # The 2026-12-11 review predates later registrations. Reproduce its
        # registry exactly, retaining the live source paths and negative controls.
        review = json.loads((PACKET / 'review.json').read_text())
        paths = {row['path'] for c in review['components'] for row in c['crates']}
        registry = json.loads((ROOT / 'research/components.json').read_text())
        # Reviewed later from target evidence; see RE-001-node115-fde-component-ownership.
        owned = {c['id']: c['implementation_paths'] for c in registry['components']}
        for path, earlier, position in (('src/node115-quantity-notification', 'risk', 22),
                                        ('src/node115-quantity-source', 'vaults', 2)):
            owned['assets'].remove(path)
            owned[earlier].insert(position, path)
        for c in registry['components']:
            c['implementation_paths'] = [p for p in c['implementation_paths'] if p in paths]
        data = (json.dumps(registry, indent=2) + '\n').encode()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         'df6578cb4e2a5cace7b86cde99413b3b68c67a1e41c4971f7d4ac7d040df61ad')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'research').mkdir()
            (root / 'research/components.json').write_bytes(data)
            (root / 'src').symlink_to(ROOT / 'src', target_is_directory=True)
            r = subprocess.run([sys.executable, str(PACKET / 'verify.py'), '--repo', str(root)],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('3/3 negative controls rejected', r.stdout)


if __name__ == '__main__':
    unittest.main()
