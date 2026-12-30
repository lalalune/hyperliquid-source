import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-json-line-writer'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('json_line_writer', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class JsonLineWriter(unittest.TestCase):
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
        return REBUILD.WRITER.copies(self.compiled, self.document, REBUILD.rules_of(self.compiled),
                                     ['Record$GT$9serialize'], code)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-json-line-writer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../tests/test_node_runtime_json_line_writer_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/abci_latency_sampler.rs', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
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

    def test_redirected_copy_operands_are_rejected(self):
        self.assertEqual(len(self.copies({})), 29)
        for row in self.compiled['put']['relocations']:
            with self.subTest(offset=hex(row['offset'])), self.assertRaises((ValueError, KeyError)):
                self.copies({0x25f19b0: self.moved(0x25f19b0, 388, row['offset'], 16)})

    def test_each_copy_has_its_own_serializer(self):
        copies = [r for r in self.document['records'] if 'copy_of' in r]
        serializers = {v for r in copies for k, v in r['own_operands'].items() if 'serialize' in k}
        self.assertEqual(len(serializers), 29)
        self.assertNotIn('0x51c9fd0', serializers)  # That of the first body.
        with self.assertRaisesRegex(ValueError, 'another type'):
            change = int(copies[1]['own_operands'][next(k for k in copies[1]['own_operands'] if 'serialize' in k)], 16)
            own = int(copies[0]['own_operands'][next(k for k in copies[0]['own_operands'] if 'serialize' in k)], 16)
            self.copies({copies[0]['start']: self.moved(copies[0]['start'], 388, 79, change - own)})

    def test_record_writers_call_these_functions(self):
        summary = self.document['summary']
        self.assertEqual((summary['record_writers'], summary['called_by_a_record_writer']), (37, 28))

    def test_changed_line_end_is_not_matched(self):
        body = bytes.fromhex(self.compiled['put']['body'])
        newline = bytes.fromhex('c604030a')  # mov byte ptr [rbx + rax], 0xa
        self.assertEqual(body.count(newline), 1)
        changed = {**self.compiled['put'], 'body': body.replace(newline, bytes.fromhex('c604030d')).hex()}
        self.assertEqual(LINK.masked_matches(self.elf, changed), [])


if __name__ == '__main__':
    unittest.main()
