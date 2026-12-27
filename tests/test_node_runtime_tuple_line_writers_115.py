import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-tuple-line-writers'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('tuple_line_writers', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK
COPY = 0x50e50b0


class TupleLineWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.bodies, cls.document = REBUILD.build(cls.compiled)
        cls.elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
        cls.labels = {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}

    def moved(self, start, size, offset, change):
        code = bytearray(self.elf.read(start, size))
        value, = struct.unpack_from('<i', code, offset)
        struct.pack_into('<i', code, offset, value + change)
        return bytes(code)

    def redirected(self, function, offset, change):
        """Operand check with one target field moved by `change` bytes."""
        compiled = {key: self.compiled[key] for key in LINK.FUNCTIONS}
        code = self.moved(LINK.FUNCTIONS[function][0], len(compiled[function]['body']) // 2, offset, change)
        LINK.check_operands(self.elf, self.labels, compiled, {function: code})

    def copies(self, code):
        return REBUILD.WRITER.copies(self.compiled, self.document, REBUILD.rules_of(self.elf), [REBUILD.ELEMENT], code)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-tuple-line-writers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_tuple_line_writers_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/itoa-1.0.11/Cargo.toml', 'probe/itoa-1.0.11/LICENSE-APACHE', 'probe/itoa-1.0.11/LICENSE-MIT', 'probe/itoa-1.0.11/src/lib.rs', 'probe/itoa-1.0.11/src/udiv128.rs', 'probe/node/Cargo.toml', 'probe/node/src/abci_latency_sampler.rs', 'probe/node/src/lib.rs', 'probe/node/src/pairs.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)
        self.assertEqual(sum(r['bytes'] for r in self.document['records']), 4114)

    def test_unchanged_operands_pass(self):
        for function in LINK.FUNCTIONS:
            self.redirected(function, self.compiled[function]['relocations'][0]['offset'], 0)

    def test_redirected_operands_are_rejected(self):
        for function in LINK.FUNCTIONS:
            for row in self.compiled[function]['relocations']:
                with self.subTest(function=function, offset=hex(row['offset'])), \
                        self.assertRaises((ValueError, KeyError)):
                    self.redirected(function, row['offset'], 16)

    def test_redirected_copy_operands_are_rejected(self):
        self.assertEqual([r['start'] for r in self.copies({})], [COPY])
        for row in self.compiled['timed']['relocations']:
            with self.subTest(offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                self.copies({COPY: self.moved(COPY, 578, row['offset'], 16)})

    def test_copy_has_its_own_element(self):
        row = next(r for r in self.compiled['timed']['relocations'] if REBUILD.ELEMENT in r['symbol'])
        with self.assertRaisesRegex(ValueError, 'another type'):
            self.copies({COPY: self.moved(COPY, 578, row['offset'], 0x5af62f0 - 0x51addb0)})

    def test_changed_null_is_not_matched(self):
        null = b'null'
        for function in ('numbered', 'placed', 'counted'):
            body = bytes.fromhex(self.compiled[function]['body'])
            self.assertEqual(body.count(null), 1)
            changed = {**self.compiled[function], 'body': body.replace(null, b'true').hex()}
            self.assertEqual(LINK.masked_matches(self.elf, changed), [])

    def test_changed_earlier_writer_is_rejected(self):
        body = bytearray.fromhex(self.compiled['first']['body'])
        body[0] ^= 1
        with self.assertRaisesRegex(ValueError, 'earlier line writer'):
            REBUILD.build({**self.compiled, 'first': {**self.compiled['first'], 'body': body.hex()}})

    def test_element_keys(self):
        self.assertEqual(self.document['elements']['0x5b57620'], ['blockNumber', 'index'])
        self.assertEqual(self.document['elements']['0x51addb0'], [
            'hardfork_version', 'initial_height', 'height', 'scheduled_freeze_height', 'consensus_time',
            'wall_clock_time'])


if __name__ == '__main__':
    unittest.main()
