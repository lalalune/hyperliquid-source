import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-time-lock-directory'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_time_lock_directory', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeTimeLockDirectory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.LINK.build(cls.compiled)
        cls.elf = REBUILD.LINK.Elf((ROOT / REBUILD.LINK.BASE.TARGET).read_bytes())
        registry = REBUILD.LINK.BASE.load_registry(ROOT)
        cls.labels = {w['start']: w['label'] for w in registry['windows']}

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by `change` bytes."""
        start = REBUILD.LINK.FUNCTIONS[function][0]
        code = bytearray(self.elf.read(start, len(self.compiled[function]['body']) // 2))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        REBUILD.LINK.check_operands(self.elf, self.labels, self.compiled, {function: bytes(code)})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-time-lock-directory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_node_time_lock_directory_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/command.rs', 'probe/base/src/config.rs', 'probe/base/src/fu.rs', 'probe/base/src/lib.rs', 'probe/base/src/lu.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/visor_time_lock.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_unchanged_operands_pass(self):
        self.redirected('directory', 0xbc, 0)

    def test_redirected_operands_are_rejected(self):
        # Configuration, both names, path format, is_dir, create, error context, formatter, Location, report.
        for offset, change in [(0x1c, 8), (0x2f, 1), (0x36, 1), (0x89, 1), (0xbc, 8), (0xe5, 8), (0xfb, 16),
                               (0x16d, 16), (0x196, 8), (0x1a9, 8)]:
            with self.subTest(offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected('directory', offset, change)

    def test_changed_mode_is_not_matched(self):
        body = bytes.fromhex(self.compiled['directory']['body'])
        mode = bytes.fromhex('c7442430ff010000')  # 0o777
        self.assertEqual(body.count(mode), 1)
        changed = {**self.compiled['directory'], 'body': body.replace(mode, bytes.fromhex('c7442430ed010000')).hex()}
        self.assertEqual(REBUILD.LINK.masked_matches(self.elf, changed), [])


if __name__ == '__main__':
    unittest.main()
