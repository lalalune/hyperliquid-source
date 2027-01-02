"""Child rows of an order collected by the renderer's caller (node #115 0x27039f0)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-exchange-child-rows-fold-27039f0'
NODE = ROOT / 'artifacts/node/115/hl-node'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402


class Packet(unittest.TestCase):
    @unittest.skipUnless(NODE.is_file(), 'node #115 is not present')
    def test_bodies_against_node(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(run.stdout, (PACKET / 'offline.log').read_text(encoding='utf-8'))

    def test_corruption_is_rejected(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        for r in json.loads((PACKET / 'census.json').read_text(encoding='utf-8'))['records']:
            code = bodies[r['source_offset']:][:r['end'] - r['start']]
            self.assertTrue(compare(code, code, r['relocations'])['relocation_qualified'])
            fields = {m['offset'] + i for m in r['relocations'] for i in range(m['width'])}
            for at in range(0, len(code), 7):
                bad = bytearray(code)
                bad[at] ^= 0x20
                self.assertEqual(compare(code, bytes(bad), r['relocations'])['relocation_qualified'], at in fields)


if __name__ == '__main__':
    unittest.main()
