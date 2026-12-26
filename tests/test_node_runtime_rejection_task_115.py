import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-rejection-task'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('rejection_task', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class RejectionTask(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}
        cls.rules = REBUILD.rules_of(cls.compiled)

    def moved(self, start, size, offset, change):
        code = bytearray(self.elf.read(start, size))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        return bytes(code)

    def copies(self, code):
        return REBUILD.WRITER.copies(self.compiled, self.document, self.rules, REBUILD.ONCE, code)

    def test_manifest(self):
        self.assertEqual({relative for _, relative in parse_manifest(PACKET / 'MANIFEST.sha256')}, {'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/connections.rs', 'probe/node/src/lib.rs', 'probe/node/src/others.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'})
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)
        summary = self.document['summary']
        self.assertEqual((summary['all_windows'], summary['all_bytes'], summary['all_first_party_bytes']),
                         (33, 11057, 6496))

    def test_redirected_operands_are_rejected(self):
        compiled = {key: self.compiled[key] for key in LINK.FUNCTIONS}
        for function, (start, *_) in LINK.FUNCTIONS.items():
            size = len(compiled[function]['body']) // 2
            LINK.check_operands(self.elf, self.labels, compiled, {function: self.elf.read(start, size)})
            for row in compiled[function]['relocations']:
                with self.subTest(function=function, offset=hex(row['offset'])), \
                        self.assertRaises((ValueError, KeyError)):
                    LINK.check_operands(self.elf, self.labels, compiled,
                                        {function: self.moved(start, size, row['offset'], 16)})

    def test_redirected_copy_operands_are_rejected(self):
        copies = {r['function']: r for r in self.copies({})}
        self.assertEqual(set(copies), {'append', 'writer', 'write', 'greeting', 'maps'})
        for function, record in copies.items():
            for row in self.compiled[function]['relocations']:
                with self.subTest(function=function, offset=hex(row['offset'])), \
                        self.assertRaises((ValueError, KeyError)):
                    self.copies({record['start']: self.moved(record['start'], record['bytes'], row['offset'], 16)})

    def test_greeting_copy_has_its_own_pair(self):
        row = next(r for r in self.compiled['greeting']['relocations'] if 'SignatureMaps' in r['symbol'])
        with self.assertRaisesRegex(ValueError, 'another type'):
            self.copies({0x5638bd0: self.moved(0x5638bd0, 166, row['offset'], 0x57e5b20 - 0x5644040)})

    def test_changed_layouts_are_not_matched(self):
        # The box size, an owned field offset and the element scale of the vectors.
        for function, old, new in (('greeting', b'\x30\x18\0\0', b'\x38\x18\0\0'),
                                   ('greeting', b'\x48\x8b\x43\x38', b'\x48\x8b\x43\x40'),
                                   ('maps', b'\x48\xc1\xe0\x05', b'\x48\xc1\xe0\x04')):
            body = bytes.fromhex(self.compiled[function]['body'])
            self.assertIn(old, body)
            changed = {**self.compiled[function], 'body': body.replace(old, new).hex()}
            self.assertEqual(LINK.masked_matches(self.elf, changed), [])


if __name__ == '__main__':
    unittest.main()
