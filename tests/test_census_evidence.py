import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from census_evidence import own_placements


class OwnPlacementsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'ev.bin').write_bytes(b'x')
        self.sha = hashlib.sha256(b'x').hexdigest()

    def registry(self, prior):
        window = {"id": "pre-1", "start": 0, "end": 16, "evidence": "ev.bin",
                  "source": {"body_sha256": "s1"}, "target_body_sha256": "t1",
                  "prior_candidate": prior}
        return {"windows": [window], "evidence_sha256": {"ev.bin": self.sha}}

    def test_mismatched_prior_path_is_not_a_placement(self):
        prior = {"id": "OTHER", "start": 99, "end": 111,
                 "target_body_sha256": "zz", "path": "ev.bin"}
        result = own_placements(self.root, self.registry(prior), "pre-")
        self.assertEqual(result, {(self.root / 'ev.bin', 'pre-1', 0, 16, 's1')})

    def test_matching_prior_path_is_a_placement(self):
        prior = {"id": "pre-1", "start": 0, "end": 16,
                 "target_body_sha256": "t1", "path": "ev.bin"}
        result = own_placements(self.root, self.registry(prior), "pre-")
        self.assertIn((self.root / 'ev.bin', 'pre-1', 0, 16, 't1'), result)


if __name__ == '__main__':
    unittest.main()
