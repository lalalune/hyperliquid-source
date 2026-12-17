"""Registry rows for the #3927 packets that add node-runtime windows."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

ITEMS = ROOT / 'research/work-items'
# Functions without a node type carry no first-party credit.
PACKETS = {'RE-012-node115-node-error-release': 'rows', 'RE-012-node115-node-disabler-launch': 'state',
           'RE-012-node115-node-checkpoint-worker': None,
           'RE-012-node115-node-time-lock-directory': None, 'RE-012-node115-abci-latency-record': None,
           'RE-012-node115-json-line-writer': None, 'RE-012-node115-tuple-line-writers': None,
           'RE-012-node115-hl-node-arguments': None}


class NodeRuntimeRegistration(unittest.TestCase):
    def test_rows_are_the_recorded_bodies(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows']}
        for packet, dependency in PACKETS.items():
            for record in json.loads((ITEMS / packet / 'records.json').read_bytes())['records']:
                if record['function'] in ('earlier_startup', 'wallet'):  # Other packets register these.
                    continue
                with self.subTest(packet=packet, start=hex(record['start'])):
                    row = rows[record['start']]
                    self.assertEqual((row['component'], row['end']),
                                     (record.get('component', 'node-runtime'), record['end']))
                    self.assertEqual(row['evidence'], f'research/work-items/{packet}/records.json')
                    self.assertEqual(row['relocations'] is None, 'linked_body_sha256' in record)
                    self.assertEqual(row['source']['body_sha256'],
                                     record.get('linked_body_sha256', record.get('source_body_sha256')))
                    expected = 'rust-alloc' if record['function'] == dependency else None
                    self.assertEqual(row.get('dependency'), record.get('dependency', expected))


if __name__ == '__main__':
    unittest.main()
