import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-disabler-launch'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_disabler_launch', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeDisablerLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = REBUILD.Elf((ROOT / REBUILD.BASE.TARGET).read_bytes())
        registry = REBUILD.BASE.load_registry(ROOT)
        cls.labels = {w['start']: w['label'] for w in registry['windows']}
        cls.windows = {}
        for record in cls.document['records']:
            cls.windows.setdefault(record['function'], []).append(record['start'])

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by `change` bytes."""
        start = max(self.windows[function])
        code = bytearray(self.elf.read(start, len(self.compiled[function]['body']) // 2))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        REBUILD.check_operands(self.elf, self.labels, self.windows, self.compiled, {start: bytes(code)})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-disabler-launch/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_whole_target_scan(self):
        self.assertEqual(self.windows, {'launch': [0x5a6cfb0], 'future': [0x5a59220],
                                        'request': [0x2ab1370, 0x2c974e0, 0x5a4bab0], 'state': [0x5a8e4c0]})

    def test_unchanged_operands_pass(self):
        self.redirected('launch', 0x84, 0)

    def test_redirected_operands_are_rejected(self):
        # Literal, import slot, vtable, request drop and unwind entry.
        for function, offset, change in [('launch', 0x3a, 1), ('launch', 0x12a, 8), ('launch', 0x15d, 24),
                                         ('launch', 0xa1, 16), ('future', 0xfa, 16), ('state', 0x30, 8)]:
            with self.subTest(function=function, offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected(function, offset, change)

    def test_changed_state_size_is_not_matched(self):
        function = dict(self.compiled['state'])
        body = bytes.fromhex(function['body'])
        self.assertEqual(body.count(REBUILD.STATE_SIZE), 2)
        function['body'] = body.replace(REBUILD.STATE_SIZE, struct.pack('<I', 0xb30)).hex()
        self.assertNotIn(0x5a8e4c0, REBUILD.masked_matches(self.elf, function))

    def test_poll_is_not_claimed(self):
        self.assertNotIn(REBUILD.POLL[1], [r['start'] for r in self.document['records']])
        self.assertEqual(len(self.compiled['poll']['body']) // 2, 382)


if __name__ == '__main__':
    unittest.main()
