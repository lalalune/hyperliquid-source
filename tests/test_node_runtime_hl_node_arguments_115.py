import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-hl-node-arguments'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('hl_node_arguments', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class HlNodeArguments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by `change` bytes."""
        code = bytearray(self.elf.read(LINK.FUNCTIONS[function][0], len(self.compiled[function]['body']) // 2))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        LINK.check_operands(self.elf, self.labels, self.compiled, {function: bytes(code)})

    def changed(self, function, old, new):
        body = bytes.fromhex(self.compiled[function]['body'])
        self.assertEqual(body.count(old), 1)
        return LINK.masked_matches(self.elf, {**self.compiled[function], 'body': body.replace(old, new).hex()})

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-hl-node-arguments/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_hl_node_arguments_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/args.rs', 'probe/base/src/lib.rs', 'probe/base/src/wallet.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/hl_node.rs', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_unchanged_operands_pass(self):
        for function in LINK.FUNCTIONS:
            self.redirected(function, self.compiled[function]['relocations'][0]['offset'], 0)

    def test_redirected_operands_are_rejected(self):
        for function in LINK.FUNCTIONS:
            for row in self.compiled[function]['relocations']:
                with self.subTest(function=function, offset=hex(row['offset'])), \
                        self.assertRaises((ValueError, KeyError)):
                    self.redirected(function, row['offset'], 16)

    def test_strings(self):
        strings = {o['literal'] for o in self.document['operands'] if 'literal' in o}
        self.assertEqual(strings, {
            'chain', 'key', 'called `Result::unwrap()` on an `Err` value', 'no wallet key provided',
            'could not parse wallet key', 'invalid wallet key'})

    def test_wallet_columns(self):
        places = [o for o in self.document['operands'] if 'location' in o and o['function'] == 'wallet']
        self.assertEqual([o['target'] for o in places], [[493, 21], [493, 62], [494, 10]])
        self.assertEqual([o['compiled'][1] for o in places], [21, 62, 10])

    def test_changed_chain_name_is_not_matched(self):
        self.assertEqual(self.changed('args', b'Loca', b'loca'), [])

    def test_changed_chain_id_is_not_matched(self):
        # mov qword ptr [r15 + 0x78], 1
        self.assertEqual(self.changed('wallet', bytes.fromhex('49c7477801000000'), bytes.fromhex('49c7477802000000')), [])


if __name__ == '__main__':
    unittest.main()
