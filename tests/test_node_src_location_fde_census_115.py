"""RE-012 node/src Location-anchored FDE census for node #115 (static, re-derived from the target)."""

import hashlib
import json
import pathlib
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
PACKET = REPO / 'research' / 'work-items' / 'RE-012-node115-node-src-location-fde-census'


class TestNodeSrcLocationFdeCensus115(unittest.TestCase):
    def test_rederive_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / 'census.py'), '--self-test'], cwd=REPO,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('self-test: 7/7 controls fail closed', out.stdout)

    def test_recorded_totals(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        t = rec['totals']
        self.assertEqual((t['node_src_locations'], t['referenced_locations'], t['lea_sites'], t['rejected_sites']), (457, 457, 612, 0))
        self.assertEqual(t['runtime_or_mixed_fdes'], {'fdes': 99, 'bytes': 511574})
        self.assertEqual(t['consensus_fdes'], {'fdes': 52, 'bytes': 180574})
        ov = rec['matched_window_overlap']
        self.assertEqual((len(ov['runtime_or_mixed']), len(ov['consensus']), ov['partial_overlaps']), (10, 2, 0))
        self.assertEqual(rec['target']['sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')

    def test_manifest(self):
        names = set()
        for line in filter(None, (PACKET / 'MANIFEST.sha256').read_text().split(chr(10))):
            digest, name = line.split('  ', 1)
            names.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(names, {'README.md', 'census.py', 'records.json'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-src-location-fde-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'census.py', 'records.json'])


if __name__ == '__main__':
    unittest.main()
