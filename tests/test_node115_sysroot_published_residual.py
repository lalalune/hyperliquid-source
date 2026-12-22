"""Check the published-sysroot residual scan: every node function equal to a published 1.95.0 body is registered."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-sysroot-published-residual'
spec = importlib.util.spec_from_file_location('sysroot_published_residual', PACKET/'scan.py')
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class SysrootPublishedResidual(unittest.TestCase):
    def test_every_hit_is_registered(self):
        self.assertEqual(scan.check(), [])

    def test_hits_are_complete_fdes(self):
        target = scan.ins.Target()
        rows = [l.split('\t') for l in (PACKET/'hits.tsv').read_text().splitlines()[1:]]
        summary = json.loads((PACKET/'summary.json').read_text())
        self.assertEqual((len(rows), sum(int(r[1]) for r in rows)), (summary['hits'], summary['hit_bytes']))
        for start, size, _, _ in rows:
            a = int(start, 16)
            self.assertIn(a, target.fdes)
            self.assertEqual(target.fdes[a]['end']-a, int(size))


if __name__ == '__main__':
    unittest.main()
