"Offline checks of the 33-byte-row Result<SmallMap> drop (RE-001 3906)."
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-small-map-drop-bool-rows'
spec = importlib.util.spec_from_file_location('small_map_drop_bool_rows', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SmallMapDropBoolRows(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / 'census.json').read_text())
        self.assertEqual([w['start'] for w in c['windows']], [0x2de1da0])
        self.assertEqual((c['total_bytes'], c['total_raw_equal_bytes']), (294, 271))
        self.assertEqual(c['windows'][0]['callees_differing_at_registered_destinations'], [0x2440e60])

    def test_shard_and_bodies(self):
        c = json.loads((PACKET / 'census.json').read_text())
        live = json.loads(verify.SHARD.read_text())
        live['windows'] = packet_rows(ROOT, live['windows'], PACKET.name)
        self.assertEqual(live, verify.shard(c))
        t = verify.census.Target()
        pool = (PACKET / 'bodies.bin').read_bytes()
        for w in c['windows']:
            body = pool[w['offset']:w['offset'] + w['length']]
            self.assertTrue(verify.masked_equal(body, [(r['offset'],) for r in w['relocations']], t.read(w['start'], w['length'])))
            bad = bytearray(body)
            bad[0] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), [(r['offset'],) for r in w['relocations']], t.read(w['start'], w['length'])))


if __name__ == '__main__':
    unittest.main()
