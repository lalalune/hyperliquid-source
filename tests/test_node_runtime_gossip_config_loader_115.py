"""The gossip config loader against node #115."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-012-node115-gossip-config-loader'
SPEC = importlib.util.spec_from_file_location('gossip_config_loader', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK
START, SIZE, COMPARED = 0x5644fd0, 4139, 3631


class GossipConfigLoader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())

    def test_manifest(self):
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rederives(self):
        body, document = REBUILD.build(self.compiled)
        self.assertEqual((body, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        record, = document['records']
        self.assertEqual((record['start'], record['bytes'], record['compared_code_bytes']), (START, SIZE, COMPARED))
        self.assertEqual(len(document['operands']), 127)

    def test_moved_fields_are_rejected(self):
        labels = REBUILD.FALLBACK.labels_of()
        native = self.elf.read(START, SIZE)
        LINK.check_operands(self.elf, labels, self.compiled, {'loader': native})
        for row in self.compiled['loader']['relocations']:
            code = bytearray(native)
            value, = struct.unpack_from('<i', code, row['offset'])
            struct.pack_into('<i', code, row['offset'], value + 8)
            with self.subTest(offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                LINK.check_operands(self.elf, labels, self.compiled, {'loader': bytes(code)})

    def test_moved_jump_table_entries_are_rejected(self):
        for index in range(4):
            changed = copy.deepcopy(self.compiled)
            changed['loader']['jump_table'][index] += 4
            with self.subTest(entry=index), self.assertRaisesRegex(ValueError, 'Jump table differs'):
                REBUILD.build(changed)

    def test_registered(self):
        row, = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] == START]
        self.assertEqual((row['end'], row['component'], row.get('dependency')), (START + SIZE, 'node-runtime', None))


if __name__ == '__main__':
    unittest.main()
