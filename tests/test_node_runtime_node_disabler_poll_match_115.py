"""Disable worker poll 0x5a6d200, compiled at edition 2024, against node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-012-node115-node-disabler-poll-match'
SPEC = importlib.util.spec_from_file_location('node_disabler_poll_match', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class NodeDisablerPoll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-disabler-poll-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederives(self):
        bodies, document = REBUILD.build(self.compiled)
        self.assertEqual((bodies, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        self.assertEqual((document['summary']['first_party_bytes'], document['summary']['compared_code_bytes']),
                         (389, 325))

    def test_moved_operands_are_rejected(self):
        record, = self.document['records']
        read = self.elf.read
        for row in record['relocations']:
            field = record['start'] + row['offset']

            def changed(address, size):
                code = bytearray(read(address, size))
                if address <= field and field + 4 <= address + size:
                    value, = struct.unpack_from('<i', code, field - address)
                    struct.pack_into('<i', code, field - address, value + 8)
                return bytes(code)
            with self.subTest(offset=hex(row['offset'])), mock.patch.object(self.elf, 'read', changed), \
                    mock.patch.object(LINK, 'Elf', lambda _: self.elf), self.assertRaises((ValueError, KeyError)):
                REBUILD.build(self.compiled)

    def test_edition_2021_body_does_not_match(self):
        launch = ROOT / 'research/work-items/RE-012-node115-node-disabler-launch/compiled.json'
        poll = json.loads(launch.read_bytes())['poll']
        self.assertEqual(len(poll['body']) // 2, 382)
        self.assertEqual(LINK.masked_matches(self.elf, poll), [])
        self.assertIn('edition = "2024"', (PACKET / 'probe/node/Cargo.toml').read_text())

    def test_registered(self):
        record, = self.document['records']
        row, = (w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] == 0x5a6d200)
        self.assertEqual((row['end'], row['component'], row.get('dependency')), (record['end'], 'node-runtime', None))


if __name__ == '__main__':
    unittest.main()
