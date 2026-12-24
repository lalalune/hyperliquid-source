"""RE-010 #3919: replay of the Exchange map readers of node #115, with corrupted inputs and registry pins."""
import hashlib
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = 'RE-010-node115-exchange-map-readers'
PACKET = ROOT / 'research/work-items' / NAME
SHARD = ROOT / 'research/byte-windows/trading-core-alt-w1.json'


def verifier():
    spec = importlib.util.spec_from_file_location('exchange_map_readers_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 artifact is absent')
class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = verifier()
        cls.node = cls.verify.Node()

    def test_bodies_and_records_replay(self):
        rec, functions = self.verify.load()
        self.verify.replay(self.node, rec, functions)
        for model in rec['models']:
            self.assertEqual(self.node.extent(int(model['address'], 16)), model['bytes'])

    def test_corrupted_inputs_are_rejected(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.verify.controls(self.node)
        self.assertRegex(out.getvalue(), r'controls rejected: [1-9]\d*')


class Registry(unittest.TestCase):
    def test_windows_match_the_records(self):
        models = json.loads((PACKET / 'records.json').read_text())['models']
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual([(w['start'], w['end']) for w in windows], [(int(m['address'], 16), int(m['end'], 16)) for m in models])
        self.assertEqual([w['target_body_sha256'] for w in windows], [m['target_body_sha256'] for m in models])

    def test_evidence_is_pinned(self):
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        for name in ('records.json', 'bodies.bin'):
            path = PACKET / name
            self.assertEqual(pins[str(path.relative_to(ROOT))], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_lock_has_no_external_source(self):
        self.assertNotIn('source =', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
