"""Replay the direct calls and negative models for the two Window writers."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-window-map-entries-115'


class WindowEntries(unittest.TestCase):
    def test_both_target_copies(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'],
                             text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PACKET / 'offline.log').read_text())
        self.assertIn('0x28e6ed0 n -> 0x259bc50, m -> 0x258e550', run.stdout)
        self.assertIn('0x53af860 n -> 0x50877d0, m -> 0x508ba60', run.stdout)
        self.assertIn('6 corruptions rejected', run.stdout)

    def test_same_writer_different_keys_and_helpers(self):
        variants = json.loads((PACKET / 'objects.json').read_bytes())
        self.assertEqual(variants['target'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        for variant, keys, length in [('plain', b'nm', 252), ('usize', b'nm', 258), ('renamed', b'ao', 258)]:
            rows = variants[variant]
            writer = rows[0]
            self.assertEqual(sha256(bytes.fromhex(writer['body'])).hexdigest(),
                             '11aa0f611a60156a5820f7f4d1775d7c8c72975a6b8de39c3a92c40fede95735')
            refs = {r['offset']: v for r, v in zip(writer['relocations'], writer['refs'], strict=True)}
            self.assertEqual(bytes.fromhex(refs[91][1] + refs[130][1]), keys)
            self.assertNotEqual(refs[104], refs[146])
            self.assertEqual(len(bytes.fromhex(rows[refs[104][1]]['body'])), length)
            self.assertEqual(len(bytes.fromhex(rows[refs[146][1]]['body'])), 258)
        self.assertEqual(sum(len(bytes.fromhex(row['body'])) for row in variants['usize']), 2858)
        self.assertEqual(sum(len(row['relocations']) for row in variants['usize']), 64)
