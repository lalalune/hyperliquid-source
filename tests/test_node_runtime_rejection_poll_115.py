"""The poll of the rejection greeting task, against node #115."""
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

PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-rejection-poll'
SPEC = importlib.util.spec_from_file_location('rejection_poll', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class RejectionPoll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = REBUILD.labels_of()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-rejection-poll/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rederives(self):
        bodies, document = REBUILD.build(self.compiled)
        self.assertEqual((bodies, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        self.assertEqual(list(document['summary'].values()), [2, 1606, 1202, 1367, 59, 8])

    def test_moved_fields_are_rejected(self):
        for record in self.document['records']:
            key = record['function']
            own = {key: self.compiled[key]}
            native = self.elf.read(record['start'], record['bytes'])
            REBUILD.check(self.elf, self.labels, own, {key: native})
            for row in record['relocations']:
                code = bytearray(native)
                value, = struct.unpack_from('<i', code, row['offset'])
                struct.pack_into('<i', code, row['offset'], value + 8)
                with self.subTest(function=key, offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                    REBUILD.check(self.elf, self.labels, own, {key: bytes(code)})

    def test_changed_jump_table_is_rejected(self):
        for row in (r for r in self.compiled['poll']['relocations'] if 'table' in r):
            for entry in range(len(row['table'])):
                own = {'poll': copy.deepcopy(self.compiled['poll'])}
                next(r for r in own['poll']['relocations'] if r['offset'] == row['offset'])['table'][entry] += 1
                with self.subTest(offset=hex(row['offset']), entry=entry), \
                        self.assertRaisesRegex(ValueError, 'jump table differs'):
                    REBUILD.check(self.elf, self.labels, own)

    def test_registered(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for record in self.document['records']:
            row = rows[record['start']]
            self.assertEqual((row['end'], row['component'], row.get('dependency')),
                             (record['end'], record['component'], record['dependency']))


if __name__ == '__main__':
    unittest.main()
