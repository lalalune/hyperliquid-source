"""Clone of a 0x80-byte value with a small ordered map and a queue (node #115 0x51f8a10)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-orderbook-holder-clone-51f8a10'
NODE = ROOT / 'artifacts/node/115/hl-node'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402


class Packet(unittest.TestCase):
    @unittest.skipUnless(NODE.is_file(), 'node #115 is not present')
    def test_bodies_against_node(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(run.stdout, (PACKET / 'offline.log').read_text())

    def test_corruption_is_rejected(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        for r in json.loads((PACKET / 'census.json').read_text())['records']:
            code = bodies[r['source_offset']:][:r['end'] - r['start']]
            self.assertTrue(compare(code, code, r['relocations'])['relocation_qualified'])
            fields = {m['offset'] + i for m in r['relocations'] for i in range(m['width'])}
            for at in range(0, len(code), 7):
                bad = bytearray(code)
                bad[at] ^= 0x20
                self.assertEqual(compare(code, bytes(bad), r['relocations'])['relocation_qualified'], at in fields)


if __name__ == '__main__':
    unittest.main()
