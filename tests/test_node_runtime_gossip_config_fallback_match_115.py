"""The gossip config fallback and the drop of its value, against node #115."""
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

PACKET = ROOT / 'research/work-items/RE-012-node115-gossip-config-fallback-match'
SPEC = importlib.util.spec_from_file_location('gossip_config_fallback_match', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK
SIZES = {'fallback': (0x5644c40, 903, 751), 'drop': (0x56378d0, 177, 149)}


class GossipConfigFallback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-gossip-config-fallback-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/gossip_config.rs', 'probe/node/src/lib.rs', 'probe/node/src/loader.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rederives(self):
        body, document = REBUILD.build(self.compiled)
        self.assertEqual((body, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        self.assertEqual({r['function']: (r['start'], r['bytes'], r['compared_code_bytes']) for r in document['records']}, SIZES)
        self.assertEqual(len(document['operands']), 45)

    def test_moved_fields_are_rejected(self):
        labels = REBUILD.labels_of()
        native = {key: self.elf.read(start, size) for key, (start, size, _) in SIZES.items()}
        LINK.check_operands(self.elf, labels, self.compiled, native)
        for key, function in self.compiled.items():
            for row in function['relocations']:
                code = bytearray(native[key])
                value, = struct.unpack_from('<i', code, row['offset'])
                struct.pack_into('<i', code, row['offset'], value + 8)
                with self.subTest(function=key, offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                    LINK.check_operands(self.elf, labels, self.compiled, {**native, key: bytes(code)})

    def test_registered(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for start, size, _ in SIZES.values():
            row = rows[start]
            self.assertEqual((row['end'], row['component'], row.get('dependency')), (start + size, 'node-runtime', None))


if __name__ == '__main__':
    unittest.main()
