"""Checks for RE-010-node115-action-dispatch-unwind-ledger."""
import csv
import hashlib
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-010-node115-action-dispatch-unwind-ledger'


class ActionDispatchUnwindLedgerTest(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fresh_derivation(self):
        out = subprocess.run([sys.executable, str(PACKET / 'ledger.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('ledger.py: OK', out.stdout)

    def test_recovered_records(self):
        ledger = runpy.run_path(str(PACKET / 'ledger.py'))
        target = ledger['unwind'].load_target()
        records = list(ledger['additional_records'](target))
        self.assertEqual(len(records), len({row[0] for row in records}))
        self.assertEqual(len(records), 42)
        self.assertEqual(sum(end - start for start, end, _, _ in records), 80687)
        with (PACKET / 'ledger.tsv').open() as fh:
            current = {int(r['start'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
        for start, end, verdict, source in records:
            row = current[start]
            self.assertEqual((int(row['end'], 16), row['status'], row['source']), (end, verdict, source))
        self.assertEqual(current[0x4210fa0]['status'], 'equal')
        self.assertNotIn(0x27881a0, current)

    def test_code_binding_and_exception_controls(self):
        ledger = runpy.run_path(str(PACKET / 'ledger.py'))
        target = ledger['unwind'].load_target()
        packet = PACKET.parent / 'RE-010-i3924-ad23-childvault'
        row, = [r for r in json.loads((packet / 'records.json').read_text())['records']
                if r['start'] == 0x534a630]
        body = bytes.fromhex((packet / 'rebuilt.hex').read_text())
        check = ledger['checked_pair']
        self.assertEqual(check(target, row, body), 'equal')
        with self.assertRaisesRegex(ValueError, 'compiler extent'):
            check(target, dict(row, end=row['end'] - 1), body)
        altered = bytearray(body)
        pos = row['source_offset']
        altered[pos] ^= 1
        new_hash = hashlib.sha256(altered[pos:pos + row['end'] - row['start']]).hexdigest()
        with self.assertRaisesRegex(ValueError, 'fixed code bytes'):
            check(target, dict(row, source_body_sha256=new_hash), bytes(altered))
        for field in ('compiled_frame', 'target_frame'):
            frame = dict(row[field], lsda='00')
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(target, dict(row, **{field: frame}), body)

    def test_pending_requires_exact_cfi(self):
        ledger = runpy.run_path(str(PACKET / 'ledger.py'))
        target = ledger['unwind'].load_target()
        packet = PACKET.parent / 'RE-010-node115-pending-evm-tx-check'
        doc = json.loads((packet / 'records.json').read_text())
        row, = doc['records']
        obj, = doc['objects']
        check = ledger['checked_pending']
        self.assertEqual(check(target, row, obj), 'equal')
        with self.assertRaisesRegex(ValueError, 'pending CIE or CFI'):
            check(target, row, dict(obj, cfi=obj['cfi'] + '00'))
        with self.assertRaisesRegex(ValueError, 'pending exception data'):
            check(target, row, dict(obj, lsda='00'))

    def test_wave_frames(self):
        ledger = runpy.run_path(str(PACKET / 'ledger.py'))
        target = ledger['unwind'].load_target()
        frames = json.loads((PACKET / 'wave_frames.json').read_text())
        check = ledger['wave_records']
        results = list(check(target, frames))
        self.assertEqual(len(results), 16)
        self.assertEqual({start for start, _, result, _ in results if result == 'padding'},
                         {0x2484830, 0x3c122f0, 0x469dfb0, 0x54cc950, 0x5439240, 0x5439d70})
        key = '0x54cc950'
        for field in ('cie', 'lsda', 'cfa'):
            altered = dict(frames[key], **{field: '01' + frames[key][field][2:]})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'wave .* drift'):
                list(check(target, {**frames, key: altered}))
        with self.assertRaisesRegex(ValueError, 'unexpected wave frame'):
            list(check(target, dict(frames, extra=frames[key])))
        for copy in ('0x2484830', '0x59daa80', '0x59daf10', '0x3c122f0'):
            altered = dict(frames[copy], personality=None)
            with self.subTest(copy=copy), self.assertRaisesRegex(ValueError, 'wave frame drift'):
                list(check(target, {**frames, copy: altered}))
        for field, value in [('range', 236), ('types', [1]), ('lsda', '00')]:
            fold = dict(frames['0x3bee3a0'], **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'wave frame drift'):
                list(check(target, {**frames, '0x3bee3a0': fold}))
        extra = dict(frames[key], cfa=frames[key]['cfa'] + '00000000')
        with self.assertRaisesRegex(ValueError, 'wave frame drift'):
            list(check(target, {**frames, key: extra}))
        # Each copy must retain its own end-of-object alignment.
        for addr, other in [('0x5439240', '0x5439d70'), ('0x5439d70', '0x5439240')]:
            altered = dict(frames[addr], cfa=frames[other]['cfa'])
            self.assertEqual(altered['cfa'], target.frame(int(addr, 16))['cfa'].hex())
            with self.subTest(addr=addr), self.assertRaisesRegex(ValueError, 'wave frame drift'):
                list(check(target, {**frames, addr: altered}))
        del frames[key]
        with self.assertRaisesRegex(ValueError, 'missing or duplicate wave frame'):
            list(check(target, frames))

    def test_name_parser_placement(self):
        ledger = runpy.run_path(str(PACKET / 'ledger.py'))
        target = ledger['unwind'].load_target()
        packet = PACKET.parent / 'RE-005-i3912-asset-neighbors'
        doc = json.loads((packet / 'owners.json').read_bytes())
        record, model = doc['records']['parse'], doc['models']['parse']
        body = (packet / 'name-unplaced.bin').read_bytes()
        check = ledger['checked_name_parser']
        self.assertEqual(check(target, model, record, body), 'equal')
        for field, offset in [('cie', 19), ('fde', 4), ('fde', 8), ('fde', 17), ('fde', 38), ('cie', 25)]:
            changed = bytearray.fromhex(model['unwind'][field])
            changed[offset] ^= 1
            edited = dict(model['unwind'], **{field: changed.hex()})
            with self.subTest(field=field, offset=offset), self.assertRaisesRegex(ValueError, 'name parser'):
                check(target, dict(model, unwind=edited), record, body)
        # Altering both the saved table and compiler bytes cannot fool replay.
        table = model['lsda'][:-2] + '01'
        with self.assertRaisesRegex(ValueError, 'name parser table drift'):
            check(target, dict(model, lsda=table), dict(record, table=table), body)
        with self.assertRaisesRegex(ValueError, 'name parser extent'):
            check(target, model, doc['records']['spot'], body)

    def test_summary(self):
        s = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual((s['windows'], s['bytes']), (838, 845203))
        self.assertEqual(s['by_status'], {'equal': [771, 764380], 'open': [11, 24968], 'padding': [56, 55855]})
        self.assertEqual(s['open_by_reason'], {'no-record': [11, 24968]})

    def test_padding_direction(self):
        out = subprocess.run([sys.executable, str(PACKET / 'padding.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        node = [line.split()[0] for line in out.stdout.splitlines() if line.startswith('0x') and 'node-padded' in line]
        self.assertEqual(node, ['0x5439d70'])
        self.assertIn('padding windows 56 bytes 55855 node-padded 1 compiled-padded 55', out.stdout)

    def test_router_counterexamples_and_new_measurements(self):
        with (PACKET / 'ledger.tsv').open() as fh:
            current = {r['start']: r for r in csv.DictReader(fh, delimiter='\t')}
        with (PACKET / 'objects.tsv').open() as fh:
            prior = {r['start']: r for r in csv.DictReader(fh, delimiter='\t')}
        for start in ('0x54a2f90', '0x54a3a00', '0x55faa80'):
            with self.subTest(start=start):
                mismatch = 'call-site-ranges' if start == '0x55faa80' else 'cfa-and-table'
                self.assertEqual(prior[start]['result'], mismatch)
                self.assertEqual(current[start]['status'], 'equal')
                self.assertEqual(current[start]['source'], 'RE-010-node115-router-cleanup-ranges')
        self.assertEqual(current['0x4200d90']['source'], 'RE-010-i3924-range-endpoints')
        handlers = [r for r in current.values() if r['source'] == 'RE-010-node115-dispatch-handler-frames']
        # The 720-byte copy moved to staking. Its compiler record still exists.
        self.assertNotIn('0x55f3d50', current)
        self.assertEqual((len(handlers), sum(int(r['bytes']) for r in handlers)), (25, 13832))


if __name__ == '__main__':
    unittest.main()
