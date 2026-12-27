'''RE-012 packet: node #115 connections.rs:571 tokio::spawn wrapper 0x5a64350 against the clean-room model.'''
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-gossip-spawn-wrapper'


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, PACKET / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERIFY = load('gossip_spawn_wrapper_verify', 'verify.py')
REBUILD = load('gossip_spawn_wrapper_rebuild', 'rebuild.py')


class GossipSpawnWrapper(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'build.sh', 'comparison.json', 'compiled.json', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/connections.rs', 'model/src/main.rs', 'offline.log', 'rebuild.py', 'rebuilt.bin', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_relocation_qualified_match(self):
        compiled = json.loads((PACKET / 'compiled.json').read_text())
        document = REBUILD.document(compiled)
        self.assertEqual(json.dumps(document, indent=1) + chr(10), (PACKET / 'comparison.json').read_text())
        comparison = document['comparison']
        self.assertTrue(comparison['relocation_qualified'])
        self.assertEqual(comparison['bytes'], 653)
        self.assertEqual(comparison['equal_non_relocation_bytes'], comparison['non_relocation_bytes'])
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), bytes.fromhex(compiled['body']))
        drops = [row['target'] for row in document['operands'] if row['symbol'] == 'drop_in_place']
        self.assertEqual(drops, ['0x5a3d8e0'] * 4)

    def test_instruction_records(self):
        target = VERIFY.TARGET.read_bytes()
        model = (PACKET / 'model.bin').read_bytes()
        document = VERIFY.build(target, model)
        document['controls_rejected'] = VERIFY.controls(target, model)
        self.assertEqual(json.dumps(document, indent=1) + chr(10), (PACKET / 'records.json').read_text())
        comparison = document['comparison']
        self.assertEqual(comparison['aligned_equal_instructions'], 130)
        self.assertEqual(comparison['target_instructions'], comparison['model_instructions'])
        self.assertEqual(len(comparison['residual_hunks']), 1)
        self.assertEqual(document['controls_rejected'], 4)

    def test_model_is_rebuilt_from_object(self):
        compiled = json.loads((PACKET / 'compiled.json').read_text())
        model = (PACKET / 'model.bin').read_bytes()
        body = bytes.fromhex(compiled['body'])
        self.assertEqual(len(model), len(body))
        fields = set()
        for row in compiled['relocations']:
            fields |= set(range(row['offset'] - (3 if row['kind'] == 22 else 0), row['offset'] + 4))
        self.assertEqual([i for i in range(len(body)) if body[i] != model[i] and i not in fields], [])


if __name__ == '__main__':
    unittest.main()
