#!/usr/bin/env python3
"""RE-005 / #3912: node #115 Action::serialize dispatcher packet (0x36b1600, 0x36ab7f0, 0x471c040)."""
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-action-serialize-dispatch'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


class ActionSerializeDispatch115Tests(unittest.TestCase):
    def test_manifest_covers_every_packet_file(self):
        rows = [line.split('  ', 1) for line in
                (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines() if line.strip()]
        self.assertEqual({rel for _, rel in rows},
                         {p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256'})
        for want, rel in rows:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)
        self.assertIn('#![forbid(unsafe_code)]', (PACKET / 'action_serialize.rs').read_text(encoding='utf-8'))

    def test_records_bind_the_three_fdes(self):
        doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        self.assertEqual(doc['target_sha256'], TARGET_SHA256)
        self.assertEqual([(r['start_va'], r['end_va'], r.get('dependency')) for r in doc['records']],
                         [('0x36b1600', '0x36b3f7d', None), ('0x36ab7f0', '0x36ab90c', None),
                          ('0x471c040', '0x471c15b', 'vendored-crates')])
        self.assertEqual(doc['summary']['bindings'],
                         {'jump-table': 1, 'rodata': 372, 'call': 99, 'got': 2, 'plt': 1})
        self.assertEqual([u['start_va'] for u in doc['unmatched']], ['0x46d72c0', '0x41b1ac0'])

    def test_verifier_rederives_the_packet_from_node115(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        proc = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn('PASS: 3/3 FDEs relocation-qualified (11188 B, 9288/9288 non-relocation B, '
                      '475 relocations bound', out)
        self.assertIn("92 arms {'unit-struct': 3, 'call': 86, 'niche': 1, 'string-field': 1, "
                      "'zst-call': 1}; 92 callee bindings", out)
        self.assertIn('1065 non-relocation byte flips, 475 +8 relocation shifts, 3 extent truncations, '
                      '372 literal mutations, 91 jump-table swaps', out)
        self.assertIn('encoding 81a474797065a46e6f6f70 match', out)
        self.assertIn('48 corrupted preimages rejected', out)
        self.assertFalse((PACKET / '__pycache__').exists())

    def test_arm_table_agrees_with_every_action_tag_table_on_main(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        proc = subprocess.run([sys.executable, str(PACKET / 'crosscheck.py')], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn('index rule (13 dispatchers): 13 agree, 0 contradict', out)
        self.assertIn('11 serializer copies (RE-010 tool): 92 agree, 0 contradict', out)
        self.assertIn('RE-010 tool decode of 0x36b1600: 227 agree, 0 contradict', out)
        self.assertIn('serde VARIANTS slices (ELF): 94 agree, 0 contradict', out)
        self.assertIn('PASS: no contradictions; negative controls rejected: 91 adjacent name swaps, '
                      '10 arm-kind changes, 13 default-index changes', out)


if __name__ == '__main__':
    unittest.main()
