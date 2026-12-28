"""Third delayed channel worker and the tokio code it uses, against node #115."""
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

PACKET = ROOT / 'research/work-items/RE-012-node115-channel-forwarder-inlined'
SPEC = importlib.util.spec_from_file_location('channel_forwarder_inlined', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class ChannelForwarderInlined(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.document = json.loads((PACKET / 'records.json').read_bytes())
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = REBUILD.labels_of()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-channel-forwarder-inlined/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/net_utils/Cargo.toml', 'probe/net_utils/src/channel.rs', 'probe/net_utils/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/channel.rs', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'probe/node/src/senders.rs', 'probe/node/src/users.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederives(self):
        bodies, document = REBUILD.build(self.compiled)
        self.assertEqual((bodies, document), ((PACKET / 'rebuilt.bin').read_bytes(), self.document))
        self.assertEqual(list(document['summary'].values()), [4, 3367, 1770, 2966, 88, 7, 13])

    def test_moved_fields_are_rejected(self):
        for record in self.document['records']:
            key = record['function']
            own = {key: self.compiled[key]}
            native = self.elf.read(record['start'], record['bytes'])
            REBUILD.check(self.elf, self.labels, own, {key: native})
            for row in record['relocations']:
                code = bytearray(native)
                value, = struct.unpack_from('<i', code, row['offset'])
                struct.pack_into('<i', code, row['offset'], value + 8)
                with self.subTest(function=key, offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                    REBUILD.check(self.elf, self.labels, own, {key: bytes(code)})

    def test_thread_local_rewrite_is_required(self):
        function = self.compiled['worker']
        row = next(r for r in function['relocations'] if 'relaxation' in r)
        native = bytearray(self.elf.read(0x5a71040, 1770))
        native[row['offset'] - 1] ^= 1
        result = REBUILD.compare(bytes.fromhex(function['body']), bytes(native), function['relocations'])
        self.assertFalse(result['relocation_qualified'])

    def test_registered(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for record in self.document['records']:
            row = rows[record['start']]
            self.assertEqual((row['end'], row['component'], row.get('dependency')),
                             (record['end'], record['component'], record['dependency']))


if __name__ == '__main__':
    unittest.main()
