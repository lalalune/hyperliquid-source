"""The drain of the pending crash height record, against node #115."""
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

PACKET = ROOT / 'research/work-items/RE-012-node115-crash-height-drain-match'
SPEC = importlib.util.spec_from_file_location('crash_height_drain_match', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK, START = REBUILD.LINK, REBUILD.START


class CrashHeightDrain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-crash-height-drain-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/ext/Cargo.toml', 'probe/ext/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/main.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rederives(self):
        body, document = REBUILD.build(self.compiled)
        self.assertEqual((body, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        record, = document['records']
        self.assertEqual((record['bytes'], record['compared_code_bytes'], len(document['operands'])), (681, 609, 18))

    def test_moved_fields_are_rejected(self):
        labels, native = REBUILD.labels_of(), self.elf.read(START, 681)
        LINK.check_operands(self.elf, labels, self.compiled, {'drain': native})
        for row in self.compiled['drain']['relocations']:
            code = bytearray(native)
            value, = struct.unpack_from('<i', code, row['offset'])
            struct.pack_into('<i', code, row['offset'], value + 8)
            with self.subTest(offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                LINK.check_operands(self.elf, labels, self.compiled, {'drain': bytes(code)})

    def test_registered(self):
        row = next(w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] == START)
        self.assertEqual((row['end'], row['component'], row.get('dependency')), (START + 681, 'node-runtime', None))


if __name__ == '__main__':
    unittest.main()
