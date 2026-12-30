"""L1Map::pop_first for a 4-byte key and a u64 value (0x4de3d10) against node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-001-node115-l1map-pop-first-k32'
SPEC = importlib.util.spec_from_file_location('l1map_pop_first_k32', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class L1MapPopFirstK32(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = REBUILD.labels_of()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1map-pop-first-k32/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/l1_map/entry.rs', 'probe/base/src/l1_map/mod.rs', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/n32/Cargo.toml', 'probe/n32/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/gossip_rpc.rs', 'probe/node/src/lib.rs', 'probe/node/src/maps.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederives(self):
        bodies, document = REBUILD.build(self.compiled)
        self.assertEqual((bodies, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        self.assertEqual(list(document['summary'].values()), [1, 525, 525, 509, 4, 0])

    def test_moved_fields_are_rejected(self):
        for record in self.document['records']:
            key = record['function']
            native = self.elf.read(record['start'], record['bytes'])
            REBUILD.check(self.elf, self.labels, self.compiled, {key: native})
            for row in record['relocations']:
                code = bytearray(native)
                value, = struct.unpack_from('<i', code, row['offset'])
                struct.pack_into('<i', code, row['offset'], value + 8)
                with self.subTest(function=key, offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                    REBUILD.check(self.elf, self.labels, self.compiled, {key: bytes(code)})

    def test_named_destinations(self):
        rows = {r['symbol']: r['destination'] for r in self.document['operands']}
        self.assertEqual(rows, {'tree pop': '0x51d9930', 'rows of deque': '0x5b86270',
                                'tree dying next': '0x51e0e30', '_Unwind_Resume': '0x63f0a50'})

    def test_changed_helper_is_rejected(self):
        for name, helper in self.compiled['helpers'].items():
            body = bytearray.fromhex(helper['body'])
            body[0] ^= 1
            changed = {**self.compiled, 'helpers': {name: {**helper, 'body': body.hex()}}}
            with self.subTest(helper=name), self.assertRaisesRegex(ValueError, 'differs'):
                REBUILD.check(self.elf, self.labels, changed)

    def test_registered(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for record in self.document['records']:
            row = rows[record['start']]
            self.assertEqual((row['end'], row['component'], row.get('dependency')),
                             (record['end'], record['component'], record['dependency']))


if __name__ == '__main__':
    unittest.main()
