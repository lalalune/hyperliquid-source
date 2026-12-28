import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-abci-latency-record'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('abci_latency_record', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)
LINK = REBUILD.LINK


class AbciLatencyRecord(unittest.TestCase):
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

    def test_bufwriter_evidence_is_independent_of_labels(self):
        packet = 'research/work-items/RE-009-i3910-buf36/'
        registry = LINK.BASE.load_registry(ROOT)
        rows = [dict(w, label='renamed') for w in registry['windows']
                if w['evidence'] == packet + 'comparison.json']
        registry['windows'] = rows
        drops = REBUILD.bufwriter_drops(self.elf, registry)
        self.assertEqual(drops, {0x2337a10, 0x41d42a0, 0x4779700, 0x582c410})
        for name in ('comparison.json', 'placed.bin'):
            pins = {**registry['evidence_sha256'], packet + name: '0' * 64}
            with self.assertRaisesRegex(ValueError, 'unpinned BufWriter'):
                REBUILD.bufwriter_drops(self.elf, dict(registry, evidence_sha256=pins))
        for change in (dict(end=rows[0]['end'] - 1), dict(target_body_sha256='0' * 64),
                       dict(id='unrelated'), dict(target='other')):
            bad = [{**rows[0], **change}, *rows[1:]]
            with self.assertRaisesRegex(ValueError, 'invalid BufWriter'):
                REBUILD.bufwriter_drops(self.elf, dict(registry, windows=bad))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-abci-latency-record/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node_runtime_abci_latency_record_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/abci_latency_sampler.rs', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'rebuilt.bin').read_bytes(), self.bodies)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_constants_have_their_values(self):
        literals = {o['offset']: struct.unpack('<d', o['literal'].encode('latin1'))[0]
                    for o in self.document['operands'] if 'literal' in o}
        self.assertEqual(literals, {0xe7: 1e9, 0xfb: float('inf'), 0x15f: 1e9, 0x173: float('inf'), 0x18e: 60.0})

    def test_unchanged_operands_pass(self):
        for function in LINK.FUNCTIONS:
            self.redirected(function, self.compiled[function]['relocations'][0]['offset'], 0)

    def test_redirected_operands_are_rejected(self):
        # Clock, subtraction, both constants, Location, observer, cap, writer; then the writer's, drop's and flush's calls.
        for function, offset, change in [
                ('finish', 0x2b, 8), ('finish', 0xb2, 8), ('finish', 0xe7, 8), ('finish', 0xfb, 8), ('finish', 0x108, 8),
                ('finish', 0x116, 8), ('finish', 0x18e, 8), ('finish', 0x1f4, 0x1e0), ('write', 0x42, 8),
                ('write', 0xc5, 8), ('write', 0xcd, 16), ('write', 0x13d, 16), ('write', 0x163, 8),
                ('drop', 0x3d, 16), ('drop', 0xaf, 16), ('flush', 0xe, 16)]:
            with self.subTest(function=function, offset=offset), self.assertRaises((ValueError, KeyError)):
                self.redirected(function, offset, change)

    def test_copies_are_distinct_complete_functions(self):
        copies = [r for r in self.document['records'] if 'copy_of' in r]
        self.assertEqual([len([r for r in copies if r['function'] == f]) for f in ('write', 'drop')], [36, 4])
        starts = [r['start'] for r in self.document['records']]
        self.assertEqual(len(set(starts)), len(starts))
        lines = [v for r in copies for k, v in r['own_operands'].items() if 'records3put' in k]
        self.assertEqual(len(set(lines)), 36)

    def copies(self, code):
        rules = REBUILD.rules_of(self.compiled, self.document)
        return REBUILD.copies(self.compiled, self.document, rules, ['records3put'], code)

    def test_redirected_copy_operands_are_rejected(self):
        self.assertEqual(len(self.copies({})), 40)
        # Rotation, constructor, drop glue, line writer, flag of one writer; BufWriter and file drops of one glue.
        for start, size, offset, change in [
                (0x452a200, 477, 0x42, 8), (0x452a200, 477, 0xc5, 8), (0x452a200, 477, 0xcd, 16),
                (0x452a200, 477, 0x13d, 16), (0x452a200, 477, 0x163, 8), (0x2df6940, 213, 0x3d, 16),
                (0x2df6940, 213, 0xaf, 16)]:
            with self.subTest(start=hex(start), offset=hex(offset)), self.assertRaises((ValueError, KeyError)):
                self.copies({start: self.moved(start, size, offset, change)})

    def test_two_copies_cannot_share_a_line_writer(self):
        change = 0x38dc850 - 0x38dd130  # The line writer of the copy at 0x452a3e0.
        with self.assertRaisesRegex(ValueError, 'another type'):
            self.copies({0x452a200: self.moved(0x452a200, 477, 0x13d, change)})

    def test_changed_field_offset_is_not_matched(self):
        body = bytes.fromhex(self.compiled['finish']['body'])
        start = bytes.fromhex('83bbd007000000')  # cmp dword ptr [rbx + 0x7d0], 0
        self.assertEqual(body.count(start), 1)
        changed = {**self.compiled['finish'], 'body': body.replace(start, bytes.fromhex('83bbd407000000')).hex()}
        self.assertEqual(LINK.masked_matches(self.elf, changed), [])


if __name__ == '__main__':
    unittest.main()
