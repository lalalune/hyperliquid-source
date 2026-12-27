"""RE-012 partial packet: hl-node Args::from_clap 0x564cce0 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-hl-node-args-from-clap'
SPEC = importlib.util.spec_from_file_location('args_from_clap_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ArgsFromClap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-hl-node-args-from-clap/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/clap/Cargo.toml', 'model/clap/src/lib.rs', 'model/hl/Cargo.toml', 'model/hl/src/hl_node.rs', 'model/hl/src/main.rs', 'model/node/Cargo.toml', 'model/node/src/hl_node.rs', 'model/node/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        c = self.records['comparison']
        self.assertEqual(self.records['target']['bytes'], 598)
        self.assertFalse(self.records['model']['raw_equal'])
        self.assertEqual((c['target_instructions'], c['model_instructions']), (155, 155))
        self.assertEqual(c['aligned_equal_instructions'], 146)
        self.assertEqual(len(c['residual_hunks']), 3)
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_residual_is_overflow_block_placement(self):
        first = self.records['comparison']['residual_hunks'][0]
        self.assertEqual(first['model'], ['js T'])
        self.assertEqual(first['target'][:4], ['jns T', 'xor edi, edi', 'mov rsi, r15', 'call qword ptr [rip + X]'])

    def test_literals_and_locations(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x92a7be'], 'chain')
        self.assertEqual(facts['0x92ab2c'], 'key')
        self.assertEqual(facts['0x64ab270'], 'Location len 19 line 26 col 14')

    def test_window_not_registered(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for window in registry['windows']:
            self.assertFalse(window['start'] < VERIFY.END and VERIFY.START < window['end']
                             and 'args-from-clap' in window.get('source', {}).get('path', ''))


if __name__ == '__main__':
    unittest.main()
