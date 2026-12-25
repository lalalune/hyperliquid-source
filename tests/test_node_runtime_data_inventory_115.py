"""RE-012 node-runtime data inventory (issue 3927): data-inventory.tsv lists the data objects node-runtime code
references, summary.json agrees with it, and a recompute from the RE-002 reference cache reproduces the stable columns."""
import csv
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-data-inventory'
CACHE = ROOT / 'work/RE-002-node115-data-objects/refs.pickle'
STABLE = ('address', 'size', 'section', 'kind', 'text_in_src')


def load(path):
    return list(csv.DictReader(path.open(), delimiter=chr(9)))


class NodeRuntimeDataInventoryTests(unittest.TestCase):
    def test_summary_matches_table(self):
        rows = load(PACKET / 'data-inventory.tsv')
        s = json.loads((PACKET / 'summary.json').read_text())
        for scope in ('exclusive', 'shared'):
            part = [r for r in rows if r['scope'] == scope]
            self.assertEqual(s[scope]['objects'], len(part))
            self.assertEqual(s[scope]['bytes'], sum(int(r['size']) for r in part))
            self.assertEqual(s[scope]['equal_bytes'], sum(int(r['equal_bytes']) for r in part))
            self.assertEqual(s[scope]['open_bytes'], sum(int(r['size']) - int(r['equal_bytes']) for r in part))
        self.assertGreater(s['exclusive']['objects'], 1700)

    def test_objects_are_disjoint_and_text_is_node_bytes(self):
        rows = load(PACKET / 'data-inventory.tsv')
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        end = 0
        for r in rows:
            a, n = int(r['address'], 16), int(r['size'])
            self.assertGreaterEqual(a, end, r['address'])
            end = a + n
            self.assertLessEqual(int(r['equal_bytes']), n)
        probe = [r for r in rows if r['address'] == '0x60595b'][0]
        self.assertEqual(node[0x60595b:0x60595b + int(probe['size'])], b'initializing with local abci_state')
        self.assertEqual(probe['text_in_src'], 'yes')

    @unittest.skipUnless(CACHE.exists(), 'RE-002 reference cache absent (run its scan.py 4)')
    def test_recompute_reproduces_stable_columns(self):
        sys.path.insert(0, str(PACKET))
        import data_inventory
        fresh = {}
        for r in data_inventory.build():
            fresh[hex(r[0])] = (hex(r[0]), str(r[1]), r[2], r[3], r[13])
        committed = load(PACKET / 'data-inventory.tsv')
        same = [r for r in committed if r['address'] in fresh]
        self.assertGreaterEqual(len(same), 0.95 * len(committed))
        for r in same:
            self.assertEqual(tuple(r[c] for c in STABLE), fresh[r['address']], r['address'])



if __name__ == '__main__':
    unittest.main()
