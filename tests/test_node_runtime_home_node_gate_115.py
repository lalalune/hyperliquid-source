"""RE-012 packet: home-node gate 0x4faca70 against the clean-room model (relocation-qualified match)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-home-node-gate'
SPEC = importlib.util.spec_from_file_location('home_node_gate_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)
RSPEC = importlib.util.spec_from_file_location('home_node_gate_rebuild', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(RSPEC)
RSPEC.loader.exec_module(REBUILD)


class HomeNodeGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-home-node-gate/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'comparison.json', 'compiled.json', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/hl/Cargo.toml', 'model/hl/src/main.rs', 'model/l1/Cargo.toml', 'model/l1/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/node.rs', 'offline.log', 'rebuild.py', 'rebuilt.bin', 'records.json', 'variant.py', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_instruction_numbers(self):
        c = self.records['comparison']
        self.assertEqual((self.records['target']['bytes'], self.records['model']['bytes']), (665, 665))
        self.assertEqual(self.records['target']['body_sha256'],
                         'a4334b5c017d5ed20c5b94ef3c14d3f7433064e301c62b61c758e82cf73e2448')
        self.assertFalse(self.records['model']['raw_equal'])
        self.assertEqual((c['target_instructions'], c['model_instructions']), (139, 139))
        self.assertEqual(c['aligned_equal_instructions'], 139)
        self.assertEqual(c['residual_hunks'], [])
        self.assertEqual(self.records['controls_rejected'], 4)

    def test_relocation_qualified_match(self):
        compiled = json.loads((PACKET / 'compiled.json').read_text())
        document = REBUILD.document(compiled)
        self.assertEqual(json.dumps(document, indent=1) + chr(10), (PACKET / 'comparison.json').read_text())
        c = document['comparison']
        self.assertTrue(c['relocation_qualified'])
        self.assertEqual((c['bytes'], c['relocation_bytes'], c['equal_non_relocation_bytes']), (665, 64, 601))
        self.assertEqual(len(document['operands']), 16)
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), bytes.fromhex(compiled['body']))

    def test_model_body_is_the_linked_object(self):
        compiled = json.loads((PACKET / 'compiled.json').read_text())
        body = bytes.fromhex(compiled['body'])
        fields = set()
        for row in compiled['relocations']:
            fields.update(range(row['offset'], row['offset'] + row['width']))
        self.assertEqual(len(self.model), len(body))
        self.assertTrue(all(self.model[i] == body[i] for i in range(len(body)) if i not in fields))

    def test_control_moved_operand_rejected(self):
        compiled = json.loads((PACKET / 'compiled.json').read_text())
        target = bytearray(VERIFY.Elf(self.target).read(VERIFY.START, VERIFY.END - VERIFY.START))
        first = compiled['relocations'][0]['offset']
        target[first] ^= 0x10
        with self.assertRaises(ValueError):
            REBUILD.bind(bytes(target), compiled)

    def test_literals_locations_and_calls(self):
        facts = self.records['facts']
        self.assertEqual(facts['0x91995c'], 'CONFIGURATION ERROR')
        self.assertEqual(facts['0x649f978'], 'Location len 16 line 971 col 25')
        self.assertEqual(facts['0x649f990'], 'Location len 16 line 991 col 37')
        self.assertEqual(facts['0x4facba5'], 'call 0x5138730')
        self.assertEqual(facts['0x4facbe3'], 'call 0x4f32560')

    def test_window_registered(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-node-runtime.json').read_text())
        rows = [w for w in shard['windows'] if w['start'] < VERIFY.END and VERIFY.START < w['end']]
        self.assertEqual([(w['id'], w['start'], w['end']) for w in rows],
                         [('node115-fp-i3927-node-home-node-gate-4faca70', VERIFY.START, VERIFY.END)])


if __name__ == '__main__':
    unittest.main()
