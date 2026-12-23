"""RE-012 node-runtime rejection reproduction finding (issue 3927): the kept lz4.rs, the variant script and the logged
outcomes agree. No build runs here; check.sh does the builds."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-rejection-reproduction'
BEFORE = '09f2e78a0f82ce6962264ec2a7d4f9a4132dc70c93a198dc08b4896896416834'


class RejectionReproductionTests(unittest.TestCase):
    def test_kept_file(self):
        self.assertEqual(hashlib.sha256((PACKET / 'lz4-before-508345cd81.rs').read_bytes()).hexdigest(), BEFORE)

    def test_variants(self):
        attr = chr(35) + '[inline]' + chr(10) + 'pub fn compress_prepend_size'
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'lz4.rs'
            target.write_text('// x' + chr(10) + attr + '(input: &[u8]) {}' + chr(10))
            subprocess.run([sys.executable, str(PACKET / 'variant.py'), 'no-inline', str(target)], check=True)
            self.assertNotIn(attr, target.read_text())
            self.assertIn('pub fn compress_prepend_size(input', target.read_text())
            subprocess.run([sys.executable, str(PACKET / 'variant.py'), 'lz4-before', str(target)], check=True)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), BEFORE)
            bad = subprocess.run([sys.executable, str(PACKET / 'variant.py'), 'other', str(target)])
            self.assertNotEqual(bad.returncode, 0)

    def test_logged_outcomes(self):
        log = (PACKET / 'offline.log').read_text()
        blocks = log.split('rejection-reproduction/check.sh ')
        outcome = {b.split()[0]: b for b in blocks[1:4]}
        self.assertIn('rejection-task: StopIteration', outcome['main'])
        self.assertIn('Fresh compiler functions differ', outcome['main'])
        for mode in ('lz4-before', 'no-inline'):
            self.assertIn('rejection-poll: {"windows": 2, "bytes": 1606', outcome[mode])
            self.assertIn('rejection-task: {"windows": 7, "bytes": 2089', outcome[mode])
        self.assertIn('FIRST-BAD 12 508345cd813473240e38995d5fb883bcbc538a53', log)
        self.assertIn('serde_json = "=1.0.152"', log)


if __name__ == '__main__':
    unittest.main()
