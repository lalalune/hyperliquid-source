"""RE-004 (#3908): the bole settle-leg closure 0x2c62590 of node #115."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-bole-settle-leg-2c62590'
START, END = 0x2c62590, 0x2c6281a


def load():
    spec = importlib.util.spec_from_file_location('bole_settle_leg_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BoleSettleLegTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load()
        cls.node = cls.verify.Node()
        cls.doc, cls.parts = cls.verify.committed()

    def test_records_follow_from_body_and_node(self):
        self.assertEqual(self.verify.records(self.node, *self.parts), self.doc)
        result = self.doc['result']
        self.assertEqual(result['equal_outside_relocations'], 622)
        self.assertEqual(result['relocation_field_bytes'], 28)

    def test_corrupted_inputs_are_refused(self):
        self.assertEqual(self.verify.controls(self.node, *self.parts), 630)

    def test_exactly_one_window(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = list(registry['windows'])
        for shard in registry['shards']:
            rows += json.loads((ROOT / shard).read_text()).get('windows', [])
        rows = [r for r in rows if r.get('target') == 'node115' and r['start'] < END and START < r['end']]
        self.assertEqual([(r['start'], r['end']) for r in rows], [(START, END)])
        self.assertEqual(rows[0]['target_body_sha256'], self.doc['target']['body_sha256'])

    def test_lock_has_no_registry_source(self):
        self.assertNotIn('source = ', (PACKET / 'harness/Cargo.lock').read_text())

    def test_manifest(self):
        listed = {}
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            listed[name] = digest
        self.assertEqual(set(listed), {'README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/settle.rs', 'offline.log', 'records.json', 'verify.py'})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        for name in ('body.bin', 'records.json', 'verify.py', 'harness/l1/src/settle.rs'):
            self.assertIn(name, listed)


if __name__ == '__main__':
    unittest.main()
