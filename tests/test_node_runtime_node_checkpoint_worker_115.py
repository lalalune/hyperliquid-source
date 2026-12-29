import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_checkpoint_worker', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeCheckpointWorker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = REBUILD.Elf((ROOT / REBUILD.BASE.TARGET).read_bytes())
        registry = REBUILD.BASE.load_registry(ROOT)
        cls.labels = {w['start']: w['label'] for w in registry['windows']}

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by `change` bytes."""
        start = REBUILD.FUNCTIONS[function][0]
        code = bytearray(self.elf.read(start, len(self.compiled[function]['body']) // 2))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        REBUILD.check_operands(self.elf, self.labels, self.compiled, {function: bytes(code)})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-checkpoint-worker/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_node_checkpoint_worker_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/aws.rs', 'probe/base/src/command.rs', 'probe/base/src/fu.rs', 'probe/base/src/lib.rs', 'probe/base/src/retry.rs', 'probe/base/src/time.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_scan_finds_one_worker_retry_mapper_and_entry(self):
        for record in self.document['records']:
            copies = {'drop': 3, 'hooks': 6}.get(record['function'], 1)
            self.assertEqual(len(record['equal_fdes']), copies, record['function'])

    def test_unchanged_operands_pass(self):
        self.redirected('worker', 0x5a, 0)

    def test_redirected_operands_are_rejected(self):
        # Literal, retry call, upload slot, LazyLock state, Location, error context;
        # Location, zip call, sleeps, format text; entry's worker slot, thread-local; hooks slot.
        for function, offset, change in [
                ('worker', 0x40, 1), ('worker', 0x5a, 16), ('worker', 0x89, 8), ('worker', 0x110, 8),
                ('worker', 0xe6, 8), ('worker', 0x147, 16), ('retry', 0x45, 8), ('retry', 0x171, 16),
                ('retry', 0x95, 8), ('retry', 0x1f8, 1), ('entry', 0x5a, 8), ('entry', 0x182, 8), ('hooks', 0x19, 8)]:
            with self.subTest(function=function, offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected(function, offset, change)

    def test_swapped_flags_are_rejected(self):
        # silent = true, remove_orig = false would store 0x0001.
        changed = copy.deepcopy(self.compiled)
        body = bytes.fromhex(changed['worker']['body'])
        store = bytes.fromhex('66c744240e0001')
        self.assertEqual(body.count(store), 1)
        changed['worker']['body'] = body.replace(store, bytes.fromhex('66c744240e0100')).hex()
        self.assertEqual(REBUILD.masked_matches(self.elf, changed['worker']), [])

    def test_changed_sleep_is_rejected(self):
        changed = copy.deepcopy(self.compiled)
        for row in changed['retry']['relocations']:
            if row['offset'] in (0x95, 0xaa):
                self.assertEqual(struct.unpack('<3d', bytes.fromhex(row['data'])), (0.001, 0.05, 1.0))
                row['data'] = struct.pack('<3d', 0.001, 0.05, 2.0).hex()
        with self.assertRaisesRegex(ValueError, 'data differs'):
            REBUILD.check_operands(self.elf, self.labels, changed)


if __name__ == '__main__':
    unittest.main()
