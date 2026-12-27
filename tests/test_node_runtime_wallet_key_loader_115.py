import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-wallet-key-loader'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_wallet_key_loader', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeWalletKeyLoader(unittest.TestCase):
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-wallet-key-loader/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_wallet_key_loader_115.py', 'README.md', 'build.sh', 'compiled.json', 'controls.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/ecore/Cargo.toml', 'probe/ecore/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/kk/Cargo.toml', 'probe/kk/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/hl_node.rs', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_each_function_is_one_complete_fde(self):
        records = {r['function']: r for r in self.document['records']}
        self.assertEqual(records['wallet']['equal_fdes'], ['0x564a410'])
        self.assertEqual(records['from_key']['equal_fdes'], ['0x1588540'])
        self.assertEqual(records['closure']['equal_fdes'], ['0x1588690'])
        self.assertEqual([(r['bytes'], r['compared_code_bytes']) for r in self.document['records']],
                         [(614, 538), (336, 320), (181, 149)])
        self.assertEqual(self.document['summary']['node_runtime_first_party_bytes'], 614)

    def test_locations_are_hl_node(self):
        locations = [r for r in self.document['operands'] if 'location' in r]
        self.assertEqual([(r['location'], r['target']) for r in locations],
                         [('node/src/hl_node.rs', [493, 21]), ('node/src/hl_node.rs', [493, 62]),
                          ('node/src/hl_node.rs', [494, 10])])

    def test_unchanged_operands_pass(self):
        self.redirected('wallet', 0x69, 0)

    def test_redirected_operands_are_rejected(self):
        for function, offset, change in [
                ('wallet', 0x32, 8), ('wallet', 0x69, 16), ('wallet', 0xec, 8), ('wallet', 0x181, 1),
                ('wallet', 0x188, 8), ('wallet', 0x1ae, 8), ('wallet', 0x1d7, 16), ('from_key', 0x84, 8),
                ('closure', 0xe, 1), ('closure', 0x18, 16), ('closure', 0xa3, 16)]:
            with self.subTest(function=function, offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected(function, offset, change)

    def test_changed_chain_id_is_rejected(self):
        changed = copy.deepcopy(self.compiled)
        body = bytes.fromhex(changed['wallet']['body'])
        store = bytes.fromhex('49c7477801000000')
        self.assertEqual(body.count(store), 1)
        changed['wallet']['body'] = body.replace(store, bytes.fromhex('49c7477802000000')).hex()
        self.assertEqual(REBUILD.masked_matches(self.elf, changed['wallet']), [])


if __name__ == '__main__':
    unittest.main()
