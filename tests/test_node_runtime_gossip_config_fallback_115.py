"""RE-012 partial packet: node #115 gossip_config.rs:113 load-or-default fallback 0x5644c40 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-gossip-config-fallback'
SPEC = importlib.util.spec_from_file_location('gossip_config_fallback_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class GossipConfigFallback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-gossip-config-fallback/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/ext/Cargo.toml', 'model/ext/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/file_tracker.rs', 'model/node/src/gossip_config.rs', 'model/node/src/limited_display.rs', 'model/node/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        c = self.records['comparison']
        self.assertEqual(self.records['target']['bytes'], 903)
        self.assertEqual(self.records['model']['bytes'], 891)
        self.assertFalse(self.records['model']['raw_equal'])
        self.assertEqual((c['target_instructions'], c['model_instructions']), (161, 160))
        self.assertEqual(c['aligned_equal_instructions'], 130)
        self.assertEqual(len(c['residual_hunks']), 19)
        self.assertEqual(c['stack_masked_equal_instructions'], 159)
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_masked_residual_is_pad_register(self):
        hunks = self.records['comparison']['stack_masked_hunks']
        self.assertEqual(len(hunks), 2)
        self.assertEqual(hunks[0]['target'], ['lea r14, [rsp + S]'])
        self.assertEqual((hunks[1]['model'], hunks[1]['target']), (['lea rdi, [rsp + S]'], ['mov rdi, r14']))

    def test_literals_and_location(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x92a85b'], 'override_gossip_config.json')
        self.assertEqual(facts['0x929aed'], '%Y-%m-%dT%H:%M:%S%.3fZ')
        self.assertEqual(facts['0x44f837'], 'using default gossip config: ')
        self.assertEqual(facts['0x64aaef8'], 'Location len 25 line 113 col 93')


if __name__ == '__main__':
    unittest.main()
