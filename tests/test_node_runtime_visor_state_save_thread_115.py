import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-visor-state-save-thread'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_visor_state_save_thread', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeVisorStateSaveThread(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = REBUILD.Elf((ROOT / REBUILD.BASE.TARGET).read_bytes())
        registry = REBUILD.BASE.load_registry(ROOT)
        cls.labels = {w['start']: w['label'] for w in registry['windows']}

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by change bytes."""
        start = REBUILD.FUNCTIONS[function][0]
        code = bytearray(self.elf.read(start, len(self.compiled[function]['body']) // 2))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        REBUILD.check_operands(self.elf, self.labels, self.compiled, {function: bytes(code)})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-visor-state-save-thread/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_visor_state_save_thread_115.py', 'README.md', 'build.sh', 'compiled.json', 'controls.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_worker_is_one_complete_fde(self):
        records = {r['function']: r for r in self.document['records']}
        self.assertEqual(records['worker']['equal_fdes'], ['0x5a39630'])
        self.assertEqual((records['worker']['bytes'], records['worker']['compared_code_bytes']), (524, 424))
        # The release glue is a common shape; the closure vtable picks 0x5a5a230.
        self.assertIn('0x5a5a230', records['drop']['equal_fdes'])

    def test_unchanged_operands_pass(self):
        self.redirected('worker', 0x95, 0)

    def test_redirected_operands_are_rejected(self):
        # Liner name, DailyLiner::new slot, read call, data_path call, Location,
        # line writer call, liner drop call, drop_slow slot; drop_slow slot of the glue.
        for function, offset, change in [
                ('worker', 0x1c, 1), ('worker', 0x2f, 8), ('worker', 0x95, 16), ('worker', 0xa4, 16),
                ('worker', 0xbb, 24), ('worker', 0xec, 16), ('worker', 0x1de, 16), ('worker', 0x1fa, 8),
                ('drop', 0xb, 8)]:
            with self.subTest(function=function, offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected(function, offset, change)

    def test_changed_sleep_is_rejected(self):
        # thread::sleep(Duration::from_secs(5)) stores 5 in r14d.
        changed = copy.deepcopy(self.compiled)
        body = bytes.fromhex(changed['worker']['body'])
        store = bytes.fromhex('41be05000000')
        self.assertEqual(body.count(store), 1)
        changed['worker']['body'] = body.replace(store, bytes.fromhex('41be0a000000')).hex()
        self.assertEqual(REBUILD.masked_matches(self.elf, changed['worker']), [])

    def test_changed_thread_shape_is_rejected(self):
        original = REBUILD.FUNCTIONS
        try:
            REBUILD.FUNCTIONS = dict(original, drop=(0x5a4d200, *original['drop'][1:]))
            with self.assertRaisesRegex(ValueError, 'Closure drop differs'):
                REBUILD.check_thread(self.elf)
        finally:
            REBUILD.FUNCTIONS = original


if __name__ == '__main__':
    unittest.main()
