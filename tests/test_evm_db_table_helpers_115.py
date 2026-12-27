"""RE-015 (issue 3909): node 115 EVM state table key builders and MessagePack decoders, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-evm-db-table-helpers'
SPEC = importlib.util.spec_from_file_location('re015_evm_db_table_helpers_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402

ROWS = [('0x3d47d20', 411, 358, 'evm'), ('0x3d47ec0', 345, 288, 'evm'), ('0x3d48020', 347, 290, 'evm'),
        ('0x3d48180', 417, 366, 'evm'), ('0x3d48330', 437, 386, 'evm'), ('0x3d484f0', 393, 341, 'evm'),
        ('0x57c4710', 345, 300, 'storage')]


class EvmDbTableHelpersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-evm-db-table-helpers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/build.rs', 'harness/rocks-sys/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_relocation_qualified(self):
        got = [(f['start'], f['size'], f['raw_equal_bytes'], f['relocation_qualified']) for f in self.rec['functions']]
        self.assertEqual(got, [(a, n, r, True) for a, n, r, _ in ROWS])
        self.assertEqual(self.rec['functions'][1]['masked_equal_twins'], ['0x57c4710'])

    def test_only_callees_differ(self):
        allowed = {'function', 'GOT'}
        for f in self.rec['functions']:
            for o in f['operands']:
                if not o['equal']:
                    self.assertIn(o['kind'], allowed, (f['start'], o['field']))
                    to = o['node'] if o['kind'] == 'function' else o['node']['to']
                    self.assertEqual(to['kind'], 'function', (f['start'], o['field']))

    def test_corrupted_body_is_rejected(self):
        f = self.rec['functions'][0]
        ours = bytearray((PACKET / 'ours.bin').read_bytes())
        node = verify.Elf((ROOT / verify.NODE).read_bytes()).read(int(f['start'], 16), f['size'])
        ours[40] ^= 1
        self.assertFalse(verify.byte_progress.compare(bytes(ours[:f['size']]), node, f['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        registry = verify.byte_progress.load_registry(ROOT)
        history = ReplacedRows(ROOT, registry)
        evidence = (PACKET / 'records.json').relative_to(ROOT).as_posix()
        for f, (_, _, _, owner) in zip(self.rec['functions'], ROWS):
            start, end = int(f['start'], 16), int(f['end'], 16)
            w, = [r for r in registry['windows'] if r['target'] == 'node115'
                  and r['start'] < end and r['end'] > start]
            self.assertEqual((w['start'], w['end'], w['component'], w['target_body_sha256']),
                             (start, end, owner, f['node_sha256']))
            # Check the registered body directly when all of its bytes match.
            if w['source']['body_sha256'] == f['node_sha256']:
                self.assertTrue(history.compare(w)['raw_equal'])
                continue
            # Replay every newer placement before checking the original compiler input.
            original = history.pinned(w, lambda row: row['evidence'] == evidence)
            self.assertEqual(original['source']['body_sha256'], f['ours_sha256'])
            self.assertEqual(history.record(original['relocations']), f['relocations'])

    def test_placement_and_original_compiler_inputs(self):
        shards = {n: json.loads((ROOT / f'research/byte-windows/fp-{n}.json').read_text())['windows'] for n in ('evm', 'storage')}
        for f, (_, _, _, owner) in zip(self.rec['functions'], ROWS):
            w, = [w for s in shards.values() for w in s if w['start'] == int(f['start'], 16)]
            self.assertIn(w, shards[owner])
            self.assertEqual((w['end'], w['component'], w['target_body_sha256']), (int(f['end'], 16), owner, f['node_sha256']))
            if owner == 'storage':
                # Retain the RE-015 comparison and require every independently placed field.
                prior = w['prior_candidate']
                for key in ('id', 'start', 'end', 'component', 'target_body_sha256'):
                    self.assertEqual(prior[key], w[key])
                packet = ROOT / 'research/work-items/RE-009-i3910-shard-placement'
                self.assertEqual(ROOT / w['evidence'], packet / 'records.json')
                self.assertEqual(ROOT / w['source']['path'], packet / 'placed.bin')
                doc = json.loads((packet / 'records.json').read_bytes())
                record, = [r for r in doc['records'] if r['start'] == w['start']]
                self.assertEqual(record['fields'], [[o['field'], int(o['node_target'], 16)] for o in f['operands']])
                self.assertEqual(record['relocations'], [])
                self.assertIsNone(w.get('relocations'))
                lo = record['source_offset']
                self.assertEqual((w['source']['offset'], w['source']['length']), (lo, f['size']))
                data = (packet / 'placed.bin').read_bytes()[lo:lo + f['size']]
                self.assertEqual(hashlib.sha256(data).hexdigest(), f['node_sha256'])
                self.assertEqual(w['source']['body_sha256'], f['node_sha256'])
                # The earlier placement stored its input digest in records.json.
                proof = json.loads((ROOT / prior['evidence']).read_bytes())
                old, = [r for r in proof['records'] if r['start'] == prior['start']]
                self.assertEqual(old['placed_body_sha256'], prior['source']['body_sha256'])
                self.assertEqual(old['placed_body_sha256'], f['node_sha256'])
                self.assertEqual(old['source_body_sha256'], f['ours_sha256'])
                offset = f['ours_offset']
                original = (PACKET / 'ours.bin').read_bytes()[offset:offset + f['size']]
                self.assertEqual(hashlib.sha256(original).hexdigest(), f['ours_sha256'])
            else:
                # Authenticate the compiler output and the intermediate RE-011
                # placement before checking the independent final placement.
                final = w
                w = final['prior_candidate']
                prior = w['prior_candidate']
                for key in ('id', 'start', 'end', 'target', 'component', 'target_body_sha256'):
                    self.assertEqual(prior[key], w[key])
                    self.assertEqual(w[key], final[key])
                source = prior['source']
                self.assertEqual(ROOT / source['path'], PACKET / 'ours.bin')
                self.assertEqual((source['offset'], source['length'], source['body_sha256']),
                                 (f['ours_offset'], f['size'], f['ours_sha256']))
                blob = (PACKET / 'ours.bin').read_bytes()
                begin = source['offset']
                original = blob[begin:begin + f['size']]
                self.assertEqual(hashlib.sha256(original).hexdigest(), f['ours_sha256'])

                mask = w['relocations']
                self.assertEqual(mask['path'], w['evidence'])
                key, index, tail = mask['pointer']
                self.assertEqual((key, tail), ('records', 'relocations'))
                record = json.loads((ROOT / w['evidence']).read_bytes())[key][index]
                self.assertEqual((record['id'], record['target_body_sha256']), (w['id'], f['node_sha256']))
                source = w['source']
                self.assertEqual((source['offset'], source['length'], source['body_sha256']),
                                 (record['source_offset'], f['size'], record['source_body_sha256']))
                data = (ROOT / source['path']).read_bytes()
                begin = source['offset']
                active = data[begin:begin + f['size']]
                self.assertEqual(hashlib.sha256(active).hexdigest(), source['body_sha256'])
                remaining = [(r['offset'], r['width']) for r in record[tail]]
                placed = bytearray(original)
                complete = bytearray(original)
                differing = []
                for op in f['operands']:
                    off = op['field']
                    disp = int(op['node_target'], 16) - (w['start'] + off + 4)
                    struct.pack_into('<i', complete, off, disp)
                    if (off, 4) not in remaining:
                        struct.pack_into('<i', placed, off, disp)
                    if active[off:off+4] != complete[off:off+4]:
                        differing.append((off, 4))
                self.assertEqual(active, placed)
                self.assertEqual(remaining, differing)
                self.assertEqual(hashlib.sha256(complete).hexdigest(), f['node_sha256'])

                packet = ROOT / 'research/work-items/RE-009-i3910-table35'
                self.assertEqual(ROOT / final['evidence'], packet / 'records.json')
                self.assertEqual(ROOT / final['source']['path'], packet / 'placed.bin')
                self.assertIsNone(final.get('relocations'))
                proof = json.loads((packet / 'records.json').read_bytes())
                row, = [r for r in proof['records'] if r['id'] == final['id']]
                self.assertEqual((row['start'], row['end']), (final['start'], final['end']))
                self.assertEqual(row['prior_sha256'], source['body_sha256'])
                self.assertEqual(row['unwind_differences'], [])
                self.assertEqual(row['prior_open'], len(remaining))
                self.assertEqual([(x['offset'], x['width']) for x in row['fields'] if x['prior_open']],
                                 remaining)
                predicted = bytearray(original)
                for field, op in zip(row['fields'], f['operands'], strict=True):
                    off = field['offset']
                    self.assertEqual((off, field['width']), (op['field'], 4))
                    self.assertEqual(int(field['address'], 16), int(op['node_target'], 16))
                    chunk = bytes.fromhex(field['predicted'])
                    self.assertEqual(chunk, complete[off:off + 4])
                    predicted[off:off + 4] = chunk
                begin = row['offset']
                self.assertEqual((final['source']['offset'], final['source']['length']), (begin, f['size']))
                self.assertEqual(final['source']['body_sha256'], f['node_sha256'])
                self.assertEqual(row['target_sha256'], f['node_sha256'])
                self.assertEqual((packet / 'placed.bin').read_bytes()[begin:begin + f['size']], predicted)
                self.assertEqual(predicted, complete)


if __name__ == '__main__':
    unittest.main()
