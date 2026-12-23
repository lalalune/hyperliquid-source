import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-015-node115-info-api-p01-owners'


class InfoApiP01Owners(unittest.TestCase):
    def test_reproduces(self):
        r = subprocess.run([sys.executable, str(PKT / 'owners.py'), '--check'], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn('check: observations.json reproduces (binary-derived fields)', r.stdout)

    def test_facts(self):
        obs = json.loads((PKT / 'observations.json').read_text())
        by = {f['start']: f for f in obs['functions']}
        self.assertEqual(len(by), 22)
        self.assertEqual({r['fde'][0] for r in by['0x22b45c0']['referrers']}, {'0x2375e90'})
        got = by['0x2f145c0']['referrers']
        self.assertEqual([r['window']['component'] for r in got], ['assets'])
        self.assertIn('info-api', {r['window']['component'] for r in by['0x2f0f090']['referrers'] if r['window']})
        self.assertEqual({r['fde'][0] for r in by['0x2977910']['referrers']}, {'0x2994990'})
        self.assertEqual(obs['pair']['len'], [948, 948])
        self.assertEqual(len(obs['pair']['differing_offsets']), 8)
        jmp = by['0x2967b00']['referrers']
        self.assertEqual([r['kind'] for r in jmp], ['jmp rel32'])
        self.assertEqual(jmp[0]['window']['id'], 'node115-i3922-server-macro-25b8400')
        evm = [r for r in by['0x29e8ec0']['referrers'] if r['fde'][0] == '0x2962aa0']
        self.assertTrue(evm and 'revm-handler' in evm[0]['location_crates'])


if __name__ == '__main__':
    unittest.main()
