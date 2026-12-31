"""Startup height scan (partial) and the library helpers of the same build, node #115."""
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

ITEMS = ROOT / 'research/work-items'
SCAN, HELPERS = (ITEMS / f'RE-012-node115-startup-end-height-{n}' for n in ('rebuild', 'helpers'))

# Registered first by RE-009-node115-checkpoint-listing.
LISTING = (0x15b58c0, 0x15b59e0)


def module(path):
    spec = importlib.util.spec_from_file_location(path.parent.name.replace('-', '_'), path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def read(packet, name):
    return json.loads((packet / name).read_bytes())


class StartupEndHeight(unittest.TestCase):
    def test_manifests(self):
        for packet in (SCAN, HELPERS):
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-startup-end-height-rebuild/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/dirs.rs', 'probe/base/src/fu.rs', 'probe/base/src/lib.rs', 'probe/base/src/lu.rs', 'probe/base/src/sat.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/startup.rs', 'records.json', 'verify.py'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-startup-end-height-helpers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compiled.json', 'rebuild.py', 'rebuilt.bin', 'records.json'])
            for line in (packet / 'MANIFEST.sha256').read_text().splitlines():
                expected, name = line.split(None, 1)
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), expected, name)

    def test_scan_is_partial_and_rederives(self):
        verify, compiled = module(SCAN / 'verify.py'), read(SCAN, 'compiled.json')
        document = verify.build(compiled)
        document['controls_rejected'] = verify.controls(compiled, document)
        self.assertEqual(document, read(SCAN, 'records.json'))
        self.assertEqual([(r['target_bytes'], r['model_bytes'], r['byte_match']) for r in document['records']],
                         [(882, 866, False), (1818, 1807, False)])

    def test_scan_models_hold_no_window(self):
        # Neither scan model equals #115, so no window may rest on one. Later packets matched both functions.
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        own = SCAN.relative_to(ROOT).as_posix() + '/'
        for record in read(SCAN, 'records.json')['records']:
            row = rows.get(record['start'])
            if row:
                self.assertEqual((row['end'], row['target_body_sha256']), (record['end'], record['target_body_sha256']))
            while row:
                source = row.get('source', {})
                self.assertNotEqual(source.get('body_sha256'), record['model_body_sha256'], row.get('id'))
                for path in (row.get('evidence') or '', source.get('path') or ''):
                    self.assertFalse(path.startswith(own), path)
                row = row.get('prior_candidate')


class Helpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rebuild, cls.compiled = module(HELPERS / 'rebuild.py'), read(HELPERS, 'compiled.json')
        cls.document = read(HELPERS, 'records.json')
        cls.elf = cls.rebuild.LINK.Elf((ROOT / 'artifacts/node/115/hl-node').read_bytes())

    def test_rederives(self):
        bodies, document = self.rebuild.build(self.compiled)
        self.assertEqual(document, self.document)
        self.assertEqual(bodies, (HELPERS / 'rebuilt.bin').read_bytes())
        self.assertEqual((len(document['records']), sum(r['bytes'] for r in document['records'])), (14, 3687))
        self.assertEqual(document['summary']['first_party_bytes'], 0)

    def test_changed_operand_of_each_copy_is_rejected(self):
        copies = [r for r in self.document['records'] if 'copy_of' in r]
        self.assertEqual(len(copies), 9)
        rules, walk = self.rebuild.rules_of(self.elf, self.compiled), self.rebuild.COPIES.copies
        check = lambda code: walk(self.compiled, self.document, rules, ['SpecFromIter', 'data'], code)  # noqa: E731
        # The parsed target is reused; it is the same file for every changed copy.
        self.enterContext(mock.patch.object(self.rebuild.LINK, 'Elf', lambda _: self.elf))
        self.assertEqual(check({}), copies)
        for record in copies:
            for row in record['relocations']:
                with self.subTest(start=hex(record['start']), offset=hex(row['offset'])):
                    code = bytearray(self.elf.read(record['start'], record['bytes']))
                    value, = struct.unpack_from('<i', code, row['offset'])
                    struct.pack_into('<i', code, row['offset'], value + 1)
                    with self.assertRaises(ValueError):
                        check({record['start']: bytes(code)})

    def test_registered_as_dependencies(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for record in self.document['records']:
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            if record['start'] not in LISTING:
                self.assertEqual(row['dependency'], record['dependency'])


if __name__ == '__main__':
    unittest.main()
