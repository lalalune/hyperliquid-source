"""#3912 OrderWireSerde: unplaced object, destination provenance and full unwind."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-order-pretty-115'
SHARD = ROOT / 'research/byte-windows/re-010-i3912-order-pretty-115.json'


class OrderPretty(unittest.TestCase):
    def test_offline_comparison(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'],
                             text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PACKET / 'offline.log').read_text())
        self.assertIn('raw 665/761, fixed 661/661', run.stdout)
        self.assertIn('CIE, resolved FDE and LSDA equal', run.stdout)
        self.assertEqual(run.stdout.count('extent mismatch'), 2)
        self.assertIn('12 corruptions rejected', run.stdout)

    def test_both_candidates_and_all_fields(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
        self.assertEqual(registry['shards'].count(SHARD.relative_to(ROOT).as_posix()), 1)
        for path in (SHARD, PACKET / 'comparison.json', PACKET / 'body.bin', PACKET / 'placed.bin'):
            key = path.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][key], sha256(path.read_bytes()).hexdigest())
        row, = json.loads(SHARD.read_bytes())['windows']
        self.assertEqual((row['start'], row['end'], row['component']), (0x2893980, 0x2893c79, 'action-wire'))
        prior = row['prior_candidate']
        self.assertEqual(prior['relocations']['pointer'], ['relocations'])
        doc = json.loads((ROOT / prior['relocations']['path']).read_bytes())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        code = bytearray((ROOT / prior['source']['path']).read_bytes())
        self.assertEqual(sha256(code).hexdigest(), prior['source']['body_sha256'])
        self.assertNotEqual(prior['source']['body_sha256'], row['target_body_sha256'])
        self.assertEqual(len(doc['targets']), 25)
        for (at, dest, _), field in zip(doc['targets'], doc['relocations'], strict=True):
            self.assertEqual(at, field['offset'])
            self.assertEqual(code[at:at+4], bytes(4))
            code[at:at+4] = (dest - row['start'] - at - 4).to_bytes(4, 'little', signed=True)
        self.assertEqual(code, (ROOT / row['source']['path']).read_bytes())
        self.assertEqual(sha256(code).hexdigest(), row['target_body_sha256'])

    def test_both_decimals_and_optional_field(self):
        doc = json.loads((PACKET / 'comparison.json').read_bytes())
        calls = {x: target for x, _, target in doc['targets']}
        self.assertEqual((calls[50], calls[63]), (0x41c57f0, 0x41c57f0))
        self.assertEqual((calls[580], calls[615], calls[647]), (0x293ad50, 0x293bc40, 0x293bcc0))
        self.assertEqual(len(doc['helpers']), 11)
        self.assertEqual(doc['helpers']['0x293ad50']['key'], '74')
        self.assertEqual(doc['helpers']['0x293bc40']['key'], '63')
        self.assertEqual(doc['location'], ['serde_json/src/ser.rs', 2022, 9])
        self.assertEqual(doc['frame']['result'], 'equal')
