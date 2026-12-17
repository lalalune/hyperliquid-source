"""Upper transport queue forwarding evidence and corruption controls."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-012-i3911-b-forward'
V = runpy.run_path(str(P / 'verify.py'))


class Forward(unittest.TestCase):
    def test_target_and_independent_link(self):
        record = json.loads((P / 'records.json').read_text())
        self.assertEqual(V['target'](), record['node'])
        raw = bytes.fromhex((P / 'linked.hex').read_text())
        rust = record['rust']
        self.assertEqual(V['bp'].digest(raw), rust['sha256'])
        self.assertEqual(len(raw), rust['end'] - rust['start'])
        self.assertNotEqual(len(raw), record['node']['bodies'][0]['size'])
        for body in (record['node']['bodies'][0], rust):
            dynamic = [r['instruction'] for r in body['references'] if r.get('dynamic')]
            self.assertEqual(dynamic.count('call QWORD PTR [rax+0x8]'), 2)
            events = [op.split()[1] for _, op in body['atomics']
                      if op.endswith('+0x10]') and op.startswith(('lock inc ', 'lock dec '))]
            self.assertEqual(events, ['dec', 'inc', 'dec', 'inc', 'dec'])

    def test_branch_and_send_mutations(self):
        pins = V['PINS']
        for pc, op in pins.items():
            with self.subTest(pc=hex(pc)), self.assertRaises(ValueError):
                V['validate']({**pins, pc: op[:-1]})
        for left, right in [(0x5a35b8b, 0x5a35cd3), (0x5a35b44, 0x5a35c59),
                            (0x5a35b3b, 0x5a35c25), (0x5a35b52, 0x5a35c72)]:
            with self.assertRaises(ValueError):
                V['validate']({**pins, left: pins[right], right: pins[left]})

    def test_closure_and_inner_drop_table(self):
        im = V['Image'](V['NODE'])
        table, arms = V['TABLE'], V['DISPATCH']
        V['tables'](im)
        for slot in (table, table+24, 0x64e0518):
            with patch.dict(im.slots, {slot: im.slots[slot]+16}), self.assertRaises(ValueError):
                V['tables'](im)
        original = im.read
        for pc, size, stride in [(table+8, 16, 8), (arms, 24, 4)]:
            for offset in range(0, size, stride):
                bad = bytearray(original(pc, size))
                bad[offset] ^= 1
                def altered(addr, length):
                    return bytes(bad) if addr == pc else original(addr, length)
                with patch.object(im, 'read', altered), self.assertRaises(ValueError):
                    V['tables'](im)

    def test_selected_census_and_wrong_extent(self):
        c = runpy.run_path(str(P / 'census.py'))
        data = json.loads((P / 'upper.json').read_text())
        rows = data['selection']
        self.assertEqual(len({r['start'] for r in rows}), len(rows))
        self.assertEqual({r['start'] for r in rows if r['status'] == 'extent-mismatch'},
                         {0x5ab2680, 0x5ab2e60, 0x5ab4390, 0x5ab5be0})
        route, = [r for r in rows if r['start'] == V['ROUTE']]
        self.assertEqual(route['status'], 'unregistered')
        evidence, = [r for r in data['evidence']['rows'] if r['start'] == V['ROUTE']]
        self.assertEqual(c['census']([route])['rows'], [evidence])
        self.assertEqual(evidence['incoming'], [V['TABLE']+24])
        for bad in [dict(route, end=route['end']-1), dict(route, sha256='0'*64)]:
            with self.assertRaises(ValueError):
                c['census']([bad])

    def test_all_upper_mismatch_references(self):
        c = runpy.run_path(str(P / 'census.py'))
        data = json.loads((P / 'upper.json').read_text())
        rows = [r for r in data['selection'] if r['status'] == 'extent-mismatch']
        observed = c['census'](rows)['rows']
        self.assertEqual(observed, [r for r in data['evidence']['rows'] if 'details' in r])
        self.assertEqual([len(r['details']) for r in observed], [6, 11, 26, 15])
        self.assertEqual([sum(len(d.get('targets', [])) for d in r['details'])
                          for r in observed], [12, 25, 30, 20])
        im = V['Image'](V['NODE'])
        original = im.read
        for start, tables in c['TABLES'].items():
            code = {pc: op for pc, _, op, _ in V['disasm'](V['NODE'], start, im.fdes[start]['end'])}
            details = next(r['details'] for r in observed if r['start'] == start)
            for addr in tables:
                pc, = [d['pc'] for d in details if d['address'] == addr]
                c['poll_ref'](im, start, code, pc, addr)
                def bad(pc, size):
                    if pc == addr:
                        return bytes(4) + original(pc+4, size-4)
                    return original(pc, size)
                with patch.object(im, 'read', bad), self.assertRaisesRegex(ValueError, 'off-instruction'):
                    c['poll_ref'](im, start, code, pc, addr)
