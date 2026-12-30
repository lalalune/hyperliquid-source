import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-hash-reachability'


class AbciHashReachability115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-hash-reachability/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'owner-leads.tsv', 'reach.py', 'reach.tsv', 'summary.json'])
        res = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_elf_columns_reproduce(self):
        res = subprocess.run([sys.executable, '-B', str(PACKET / 'reach.py'), '--check'], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('check ok', res.stdout)

    def test_counts_match_files(self):
        rows = [r.split('\t') for r in (PACKET / 'reach.tsv').read_text().splitlines()[1:]]
        summary = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(len(rows), summary['reached_below_entries']['functions'])
        strict = [r for r in rows if r[3] == '1']
        self.assertEqual((len(strict), sum(int(r[2]) for r in strict)), (1988, 556503))
        self.assertEqual(summary['strict_only_through_entries'], dict(functions=1988, bytes=556503))
        roots = [r for r in rows if r[5] == '1']
        self.assertEqual(len(roots), 1352)
        self.assertTrue(all(r[3] == '1' for r in roots))


if __name__ == '__main__':
    unittest.main()
