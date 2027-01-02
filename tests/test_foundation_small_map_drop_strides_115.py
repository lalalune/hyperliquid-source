"Offline checks of the 208-byte-row Result<SmallMap> drops (RE-001 3906)."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-small-map-drop-strides'
spec = importlib.util.spec_from_file_location('small_map_drop_strides', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SmallMapDropStrides(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / 'census.json').read_text(encoding='utf-8'))
        self.assertEqual([w['start'] for w in c['windows']], [0x2deb630, 0x2deb700])
        self.assertEqual((c['total_bytes'], c['total_raw_equal_bytes']), (392, 340))
        self.assertTrue(all(w['callees_equal'] == 2 for w in c['windows']))

    def test_shard_and_bodies(self):
        c = json.loads((PACKET / 'census.json').read_text(encoding='utf-8'))
        live_doc = json.loads(verify.SHARD.read_text(encoding='utf-8'))
        exp_doc = verify.shard(c)
        self.assertEqual(live_doc.get("schema_version"), exp_doc.get("schema_version"))
        self.assertEqual(len(live_doc["windows"]), len(exp_doc["windows"]))
        for live, exp in zip(live_doc["windows"], exp_doc["windows"]):
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual((live["id"], live["start"], live["end"], live["target_body_sha256"]),
                             (exp["id"], exp["start"], exp["end"], exp["target_body_sha256"]))
            self.assertEqual(orig, exp)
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
