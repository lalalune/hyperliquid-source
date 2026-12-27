"""RE-001-node115-rule-h-cgu-copy-split: committed output is self-consistent; registry-free pair verdicts hold."""
import collections, hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-node115-rule-h-cgu-copy-split'


class RuleHCguCopySplit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PKT / 'split.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-rule-h-cgu-copy-split/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'run.sh', 'split.json', 'split.py', 'spot.py'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_summary_consistent_with_rows(self):
        s, rows = self.doc['summary'], self.doc['windows']
        self.assertEqual(len(rows), s['windows_outside_largest_class'])
        self.assertEqual(sum(r['bytes'] for r in rows), s['bytes_outside_largest_class'])
        v = collections.defaultdict(lambda: [0, 0])
        for r in rows:
            v[r['verdict']][0] += 1
            v[r['verdict']][1] += r['bytes']
            kinds = set(r['sites'])
            self.assertTrue(kinds)
            if r['verdict'] == 'copy-equivalent':
                self.assertTrue(kinds <= set(['code-copy', 'data-equal64', 'data-pointer-copy', 'jump-table-equal']))
            elif r['verdict'] == 'different':
                self.assertTrue(kinds & set(['code-different', 'data-different', 'offset-missing']))
        self.assertEqual(dict(v), s['verdict'])

    def test_offline_log_pins_split_digest(self):
        digest = hashlib.sha256((PKT / 'split.json').read_bytes()).hexdigest()
        self.assertIn(digest, (PKT / 'offline.log').read_text())

    def test_pairs_binary_only(self):
        out = subprocess.run([sys.executable, '-B', str(PKT / 'split.py'), '--pairs'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-1500:])
        lines = out.stdout.split(chr(10))
        self.assertIn('0x231e050 0x43bd910 code-copy fde_len 142 142', lines)
        self.assertIn('0x25e8750 0x41c6110 code-different fde_len 1184 1270', lines)
        self.assertIn('0x60c982 0x7d0ea0 data-differs-after-byte0 fde_len None None', lines)
        self.assertIn('0x5fe7b3 0x7d07c9 data-equal64 fde_len None None', lines)


if __name__ == '__main__':
    unittest.main()
