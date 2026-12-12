"""Independent verification and negative controls for first-party node #115 byte census."""
import importlib.util
import json
import struct
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    'fp_byte_census_115',
    ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.py',
)
fp_census = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fp_census)


class FirstPartyByteCensus115Tests(unittest.TestCase):
    def test_committed_packet_verifies_against_authenticated_node115(self):
        result = fp_census.verify_committed(ROOT, rebuild=False)
        totals = result['totals']
        self.assertEqual(totals['windows'], 1008)
        self.assertEqual(totals['relocation_qualified_windows'], 1008)
        self.assertEqual(totals['components'], 23)
        self.assertEqual(totals['bytes'], 138449)
        self.assertEqual(totals['raw_equal_windows'], 6)

    def test_registry_registers_first_party_windows_separately_from_dependencies(self):
        components = json.loads((ROOT / 'research/components.json').read_text())['components']
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', components)
        fp_rows = [r for r in coverage['windows'] if 'dependency' not in r]
        dep_rows = [r for r in coverage['windows'] if 'dependency' in r]
        self.assertEqual(len(fp_rows), 4517)
        self.assertTrue(all(r['id'].startswith(('node115-fp-', 'node115-w20-fp-')) for r in fp_rows))
        map_packet = ROOT / 'research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/windows.json'
        map_ids = {w['id'] for w in json.loads(map_packet.read_text())['windows']}
        self.assertLessEqual(map_ids, {r['id'] for r in fp_rows})
        self.assertTrue(all(r['relocation_qualified'] for r in fp_rows))
        visitor_packet = 'research/work-items/RE-001-node115-visitor-diagnostics'
        visitors = [r for r in fp_rows if r['evidence'] == visitor_packet + '/comparison.json']
        self.assertEqual(len(visitors), 80)
        self.assertTrue(all(r['raw_equal'] and not r['relocation_bytes'] for r in visitors))
        for row in visitors:
            self.assertEqual(row['id'], row['prior_candidate']['id'])
            self.assertEqual(row['target_body_sha256'], row['prior_candidate']['target_body_sha256'])
            self.assertIsNotNone(row['prior_candidate']['relocations'])
        # The key-taking 244-byte lookup also occurs as std::thread::LocalKey::with.
        self.assertIn('node115-fp-held-identity-154cd10', {r['id'] for r in fp_rows})
        self.assertEqual(next(r for r in dep_rows if r['id'] == 'node115-held-identity-15d3ff0')['dependency'],
                         'rust-std')
        self.assertEqual(len(dep_rows), 65323)
        self.assertEqual(sum(c['windows'] for c in coverage['components'].values()), 4517)
        self.assertEqual(
            sum(c['bytes'] for c in coverage['components'].values()),
            sum(r['bytes'] for r in fp_rows),
        )

    def test_occupied_replacement_cleanup_and_bindings(self):
        from freeze_snapshot_115 import read_va
        packet = ROOT / 'research/work-items/RE-001-node115-l1map-entries'
        report = json.loads((packet / 'linked-comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        linked = (packet / 'linked-code.bin').read_bytes()
        before = (packet / 'unlinked.bin').read_bytes()
        records = {int(r['start'], 16): r for r in report['records']}
        self.assertEqual((len(records), len(before), len(linked)), (23, 2836, 2836))
        # The old V moves out. A failed queue check drops the incoming V at +16
        # for the shared owner and at +0 for the nested map.
        for va, pad, adjust, target in [(0x24252e0, 0xd5, b'\x48\x83\xc3\x10', 0x2438380),
                                        (0x24253e0, 0x8e, b'', 0x242ae90)]:
            rec = records[va]
            table = rec['unwind']
            lsda = bytes.fromhex(table['lsda_bytes'])
            self.assertEqual(read_va(image, int(table['lsda'], 16), len(lsda)), lsda)
            first = table['calls']['call_sites'][0]
            self.assertEqual((int(first['landing_pad'], 16), first['action']), (pad, 0))
            prefix = b'\x49\x89\xc6' + adjust + b'\x48\x89\xdf\xe8'
            self.assertEqual(read_va(image, va+pad, len(prefix)), prefix)
            field = va + pad + len(prefix)
            self.assertEqual(field + 4 + struct.unpack('<i', read_va(image, field, 4))[0], target)
        for start, rec in records.items():
            off, n = rec['offset'], rec['length']
            raw = bytearray(before[off:off+n])
            native = read_va(image, start, n)
            for f in rec['fields']:
                pos = f['offset']
                self.assertEqual(raw[pos:pos+4], bytes(4))
                struct.pack_into('<i', raw, pos, f['destination'] - start - pos - 4)
            self.assertEqual(bytes(raw), linked[off:off+n])
            self.assertEqual(bytes(raw), native)
            self.assertNotEqual(bytes(raw), read_va(image, start+1, n))
            if rec['near']:
                # Substituting another equally good standalone destructor breaks the caller.
                alt = next(p for p in rec['candidates'] if p != start)
                caller = records[rec['near']]
                o, length = caller['offset'], caller['length']
                wrong = bytearray(linked[o:o+length])
                pos, = [f['offset'] for f in caller['fields'] if f['destination'] == start]
                struct.pack_into('<i', wrong, pos, alt - rec['near'] - pos - 4)
                cmp = byte_progress.compare(bytes(wrong), linked[o:o+length], caller['fields'])
                self.assertTrue(cmp['relocation_qualified'])
                self.assertFalse(cmp['raw_equal'])

    def test_visitor_literal_addresses_and_negative_controls(self):
        from freeze_snapshot_115 import read_va, relative_relocations
        packet = ROOT / 'research/work-items/RE-001-node115-visitor-diagnostics'
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        links = relative_relocations(image)
        linked = (packet / 'linked.bin').read_bytes()
        before = (packet / 'unlinked.bin').read_bytes()
        self.assertEqual((len(before), len(linked)), (2000, 2000))
        tables = set()
        for rec in report['records']:
            start, off = int(rec['start'], 16), rec['offset']
            native = read_va(image, start, 25)
            self.assertEqual(linked[off:off+25], native)
            addr = start + 18 + struct.unpack_from('<i', native, 14)[0]
            size = struct.unpack_from('<I', native, 19)[0]
            self.assertEqual(addr, int(rec['destination'], 16))
            self.assertEqual(read_va(image, addr, size), rec['text'].encode())
            for base in rec['vtables']:
                self.assertNotIn(base, tables)
                tables.add(base)
                self.assertEqual(links[int(base, 16)+24], start)
            wrong = bytearray(before[off:off+25])
            struct.pack_into('<i', wrong, 14, int(rec['wrong_destination'], 16) - start - 18)
            check = byte_progress.compare(bytes(wrong), native, [report['relocation']])
            self.assertTrue(check['relocation_qualified'])
            self.assertFalse(check['raw_equal'])
            self.assertEqual(check['raw_difference_offsets'], rec['wrong_mismatches'])
            wrong[19] ^= 1
            self.assertFalse(byte_progress.compare(bytes(wrong), native, [report['relocation']])['relocation_qualified'])
        self.assertEqual(len(tables), 251)

    def test_negative_controls_reject_non_relocation_byte_mutation(self):
        census_data = json.loads(
            (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.json').read_text()
        )
        bodies = (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/bodies.bin').read_bytes()
        # Pick one zero-relocation raw-equal window and one relocation-qualified window
        raw_rec = next(r for r in census_data['records'] if r['raw_equal'] and not r['relocations'])
        rel_rec = next(r for r in census_data['records'] if r['relocations'])
        for rec in (raw_rec, rel_rec):
            src = bytearray(bodies[rec['source_offset']:rec['source_offset'] + rec['bytes']])
            masked = set()
            for row in rec['relocations']:
                masked.update(range(row['offset'], row['offset'] + row['width']))
            unmasked_idx = next(i for i in range(len(src)) if i not in masked)
            mutated = bytes(src[:unmasked_idx]) + bytes([src[unmasked_idx] ^ 0xff]) + bytes(src[unmasked_idx + 1:])
            cmp = byte_progress.compare(mutated, bytes(src), rec['relocations'])
            self.assertFalse(cmp['relocation_qualified'])
            self.assertIn(unmasked_idx, cmp['non_relocation_difference_offsets'])


if __name__ == '__main__':
    unittest.main()
