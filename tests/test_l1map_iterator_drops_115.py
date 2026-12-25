"""Offline replay of the owning L1Map iterator drops and `next` matched in node #115."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-l1map-iterator-drops'
spec = importlib.util.spec_from_file_location('l1map_iterator_drops', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class IteratorDrops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.stored = json.loads((PACKET / 'records.json').read_text())
        cls.data = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, stored, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, stored, data)

    def test_replay(self):
        self.assertEqual(packet.measure(self.image, self.stored, self.data),
                         dict(functions=128, bytes=27764, raw_equal=25935, relocations=487, callees=74))

    def test_every_changed_byte_is_rejected(self):
        for number in {r['function'] for r in self.stored['records']}:
            start = next(r['start'] for r in self.stored['records'] if r['function'] == number)
            source = self.stored['functions'][number]
            masked = {f['offset'] + i for f in source['relocations'] for i in range(4)}
            for at in range(source['length']):
                body = bytearray(self.data[source['offset']:][:source['length']])
                body[at] ^= 1
                same = packet.compare(bytes(body), self.image.body(start), source['relocations'])
                self.assertEqual(same['relocation_qualified'], at in masked)

    def test_callees_tell_equal_bodies_apart(self):
        # Iterators over (String, u8), (String, u32) and (String, u64) have equal drop glue; dying_next differs.
        by_layout = {r['layout']: r for r in self.stored['records'] if r['what'] == 'drop'}
        layouts = ['String, u8', 'String, u32', 'String, u64']
        source = lambda layout: self.stored['functions'][by_layout[layout]['function']]
        self.assertEqual(len({source(layout)['sha256'] for layout in layouts}), 1)
        for mine in layouts:
            for other in layouts:
                record = dict(by_layout[other], start=by_layout[mine]['start'], end=by_layout[mine]['end'])
                if mine != other:
                    self.rejects(dict(self.stored, records=[record]), self.data, 'differs from')

    def test_locations_and_imports_are_checked(self):
        for symbol in {f['symbol'] for g in self.stored['functions'] for f in g['relocations']
                       if packet.outside(f['symbol'])}:
            stored = copy.deepcopy(self.stored)
            for g in stored['functions'] + stored['records']:
                for f in g['relocations']:
                    if f['symbol'] == symbol:
                        f['symbol'] = symbol + '0' if symbol.startswith('Location') else next(
                            s for s in packet.EXTERNAL if s != symbol)
            self.rejects(stored, self.data, 'does not lead to')

    def test_bounds_and_source_are_checked(self):
        record = self.stored['records'][0]
        self.rejects(dict(self.stored, records=[dict(record, end=record['end'] - 1)]), self.data, 'not a whole function')
        self.rejects(self.stored, bytes([self.data[0] ^ 1]) + self.data[1:], 'source body')

    def test_registered_windows_come_from_the_records(self):
        want = {w['start']: w for w in packet.windows(self.image, self.stored)}
        shard = json.loads(packet.SHARD.read_text())['windows']
        mine = [w.get('prior_candidate') or w for w in shard if (w.get('prior_candidate') or w)['source']['path'].startswith(packet.REL + '/')]
        self.assertTrue(mine)
        placed = {}
        for window in mine:
            self.assertEqual(window, want[window['start']])
            # Rule (h): windows of one compiled function share every destination.
            record = self.stored['records'][window['relocations']['pointer'][1]]
            places = [self.image.destination(window['start'], f) for f in record['relocations']]
            self.assertEqual(placed.setdefault(record['function'], places), places)


if __name__ == '__main__':
    unittest.main()
