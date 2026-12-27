"""RE-012 partial packet: node #115 replay_deploy_cold_quorum load 0x5a6d760 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-replay-cold-quorum-load'
SPEC = importlib.util.spec_from_file_location('replay_cold_quorum_load_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ReplayColdQuorumLoad(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.models = {name: (PACKET / spec[3]).read_bytes() for name, spec in VERIFY.FUNCS.items()}
        cls.document = VERIFY.build(cls.target, cls.models)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-replay-cold-quorum-load/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.py', 'model-replay-load.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/main.rs', 'model/node/src/node.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.models)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        f = self.records['functions']['replay-load']
        c = f['comparison']
        self.assertEqual((f['target']['bytes'], f['model']['bytes']), (970, 970))
        self.assertFalse(f['model']['raw_equal'])
        self.assertEqual((c['target_instructions'], c['model_instructions']), (184, 184))
        self.assertEqual(c['aligned_equal_instructions'], 183)
        self.assertEqual(len(c['residual_hunks']), 2)
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_literal_and_locations(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x93b0f0'], 'initial_nv_stream_greeting_src')
        self.assertEqual(facts['0x64b8b50'], 'Location len 16 line 1012 col 9')
        self.assertEqual(facts['0x64b8b68'], 'Location len 16 line 1013 col 14')


if __name__ == '__main__':
    unittest.main()
