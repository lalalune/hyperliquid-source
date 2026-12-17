import json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-constants-scope-census'


def run(name):
    return subprocess.run([sys.executable, '-B', str(PACKET / name)], capture_output=True, text=True, cwd=ROOT)


class ConstantsScopeCensus115(unittest.TestCase):
    def test_census_reproduces(self):
        r = run('census.py')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_scope_reproduces(self):
        r = run('scope.py')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_recorded_numbers(self):
        c = json.loads((PACKET / 'census.json').read_text())
        s = json.loads((PACKET / 'scope.json').read_text())
        self.assertEqual(len(c['anchors']), 10)
        self.assertEqual(c['summary']['referencing_fdes'], 195)
        self.assertEqual(s['scope_union'], {'extents': 80, 'bytes': 52888})
        self.assertEqual(s['outside_cgu']['extents'], 39)
        self.assertEqual([r['start'] for r in s['unregistered']], ['0x2e11b00'])


if __name__ == '__main__':
    unittest.main()
