"""RE-012 partial packet: node #115 cold-quorum L1 hash check closure (0x5444cb0, 0x59ed8f0) against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-cold-quorum-closure'
SPEC = importlib.util.spec_from_file_location('cold_quorum_closure_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ColdQuorumClosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.models = {name: (PACKET / spec[3]).read_bytes() for name, spec in VERIFY.FUNCS.items()}
        cls.document = VERIFY.build(cls.target, cls.models)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'build.sh', 'verify.py', 'experiments.py', 'model-install-closure.bin', 'model-in-worker.bin', 'records.json', 'offline.log', 'model/Cargo.toml', 'model/Cargo.lock', 'model/l1/Cargo.toml', 'model/l1/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/hl/Cargo.toml', 'model/hl/src/main.rs'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.models)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        expected = {'install-closure': (746, 752, 152, 152, 126, 18), 'in-worker': (854, 860, 175, 175, 148, 19)}
        for name, (tb, mb, ti, mi, eq, hunks) in expected.items():
            f = self.records['functions'][name]
            c = f['comparison']
            self.assertEqual((f['target']['bytes'], f['model']['bytes']), (tb, mb))
            self.assertFalse(f['model']['raw_equal'])
            self.assertEqual((c['target_instructions'], c['model_instructions']), (ti, mi))
            self.assertEqual(c['aligned_equal_instructions'], eq)
            self.assertEqual(len(c['residual_hunks']), hunks)
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_literal_and_locations(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x44aed6'], 'cold quorum l1 hash mismatch: computed=')
        self.assertEqual(facts['0x64aafe0'], 'Location len 16 line 1023 col 21')
        self.assertEqual(facts['0x64aafc8'], 'Location len 16 line 1030 col 22')


if __name__ == '__main__':
    unittest.main()
