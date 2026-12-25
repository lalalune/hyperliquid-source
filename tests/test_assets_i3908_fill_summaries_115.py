"""RE-004 (#3908): node #115 `assets` perp and spot fill summaries, 0x5a22c10 and 0x5a22910."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-fill-summaries'


class FillSummariesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('i3908_fill_summaries', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.target = cls.census.Target()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.parts = [cls.bodies[w['source']['offset']:][:w['source']['length']] for w in cls.doc['windows']]

    def test_both_match(self):
        results = self.census.verify(self.target)
        self.assertEqual([(r['bytes'], r['raw_equal_bytes']) for r in results], [(736, 694), (763, 715)])
        self.assertEqual([len(rows) for rows in self.doc['relocations']], [13, 15])

    def test_any_corrupted_byte_outside_relocations_fails(self):
        for which, (body, rows) in enumerate(zip(self.parts, self.doc['relocations'])):
            masked = {r['offset'] + i for r in rows for i in range(4)}
            for at in set(range(len(body))) - masked:
                bad = bytearray(body)
                bad[at] ^= 1
                with self.assertRaises(ValueError):
                    self.census.check(self.target, bytes(bad), rows, which)

    def test_corrupted_relocation_field_fails_the_digest(self):
        bad = bytearray(self.bodies)
        bad[self.doc['relocations'][0][0]['offset']] ^= 1
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.census.verify(self.target, bytes(bad))

    def test_wrong_destination_fails(self):
        for which, original in enumerate(self.doc['relocations']):
            for i in range(len(original)):
                rows = copy.deepcopy(original)
                rows[i]['addend'] += 1
                with self.subTest((which, i)), self.assertRaises((ValueError, KeyError)):
                    self.census.check_fields(self.target, rows, which)

    def test_not_registered(self):
        """Another packet holds these two windows; pins here would count the evidence twice."""
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['evidence_sha256']
        self.assertFalse([name for name in pins if name.startswith(PACKET.relative_to(ROOT).as_posix() + '/')])
        shard = json.loads((ROOT / 'research/byte-windows/assets-p02.json').read_text(encoding='utf-8'))
        rows = {w['start']: w for w in shard['windows']}
        for w in self.doc['windows']:
            other = rows[w['start']]
            self.assertEqual((other['end'], other['target_body_sha256']), (w['end'], w['target_body_sha256']))
            self.assertNotIn(PACKET.name, other['evidence'])


if __name__ == '__main__':
    unittest.main()
