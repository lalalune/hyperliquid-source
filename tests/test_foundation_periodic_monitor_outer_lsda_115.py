import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-periodic-monitor-outer-lsda'
spec = importlib.util.spec_from_file_location('periodic_outer_lsda', PACKET / 'replay.py')
outer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outer)


class PeriodicOuterLSDATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = json.loads((PACKET / 'evidence.json').read_bytes())

    def test_authenticated_target_and_negative_probe_replay(self):
        summary = outer.replay(copy.deepcopy(self.evidence))
        self.assertEqual(summary['target_size'], 430)
        self.assertEqual(summary['candidate_size'], 469)
        self.assertEqual(summary['target_sites'], 10)
        self.assertEqual(summary['candidate_sites'], 14)
        self.assertEqual(summary['helper_size'], 472)
        self.assertFalse(summary['registered'])

    def test_target_body_and_lsda_corruption_are_rejected(self):
        for owner in ('target', 'candidate'):
            changed = copy.deepcopy(self.evidence)
            body = bytearray.fromhex(changed[owner]['body_hex'])
            body[0x51] ^= 1
            changed[owner]['body_hex'] = body.hex()
            with self.assertRaises(ValueError):
                outer.replay(changed)
            changed = copy.deepcopy(self.evidence)
            raw = bytearray.fromhex(changed[owner]['lsda']['raw_hex'])
            raw[5] ^= 1
            changed[owner]['lsda']['raw_hex'] = raw.hex()
            with self.assertRaises(ValueError):
                outer.replay(changed)

    def test_calls_sites_and_relocation_masks_are_not_mutable_evidence(self):
        changed = copy.deepcopy(self.evidence)
        changed['candidate']['calls'][0]['offset'] += 1
        with self.assertRaisesRegex(ValueError, 'disassembly drift'):
            outer.replay(changed)
        changed = copy.deepcopy(self.evidence)
        changed['candidate']['lsda']['sites'][1][2] += 1
        with self.assertRaisesRegex(ValueError, 'call-site drift'):
            outer.replay(changed)
        changed = copy.deepcopy(self.evidence)
        changed['candidate']['relocations'][0]['offset'] += 1
        with self.assertRaises(ValueError):
            outer.replay(changed)

    def test_probe_source_and_baseline_identity_controls(self):
        changed = copy.deepcopy(self.evidence)
        changed['probes']['block']['production_sha256'] = '00' * 32
        with self.assertRaisesRegex(ValueError, 'source digest'):
            outer.replay(changed)
        changed = copy.deepcopy(self.evidence)
        changed['probes']['match']['body_hex'] = changed['probes']['helper']['body_hex']
        changed['probes']['match']['source_size'] = 472
        changed['probes']['match']['fde']['end'] = changed['probes']['match']['fde']['start'] + 472
        with self.assertRaises(ValueError):
            outer.replay(changed)


if __name__ == '__main__':
    unittest.main()
