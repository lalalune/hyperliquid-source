# SPDX-License-Identifier: MIT
"""Regress the static #115 EVM RPC limits reload witness without building the node."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3922-rpc-limits-reload-115'


class LimitsReload(unittest.TestCase):
    def test_complete_packet(self):
        files = {'README.md', 'build.py', 'probe.rs', 'verify.py', 'records.json', 'offline.log',
                 'reload.bin', 'placed.bin', 'non-strict.bin'}
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual(len(lines), len(files))
        self.assertEqual({line.split('  ', 1)[1] for line in lines}, files)
        for line in lines:
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_field_writes(self):
        doc = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((doc['start'], doc['end']), (0x16E5BA0, 0x16E5E20))
        raw, linked, control = [(PACKET / name).read_bytes()
                                for name in ('reload.bin', 'placed.bin', 'non-strict.bin')]
        self.assertEqual(list(map(len, (raw, linked, control))), [640] * 3)
        self.assertEqual(len(doc['compiled']['relocations']), 20)
        fields = set()
        for rel, binding in zip(doc['compiled']['relocations'], doc['placements'], strict=True):
            pos = rel['offset']
            self.assertEqual(pos, binding['offset'])
            fields.update(range(pos, pos + 4))
            disp = int.from_bytes(linked[pos:pos+4], 'little', signed=True)
            self.assertEqual(doc['start'] + pos + disp, binding['address'] + rel['addend'])
        self.assertEqual(len(fields), 80)
        self.assertEqual(sum(a == b for a, b in zip(raw, linked)), 561)
        self.assertFalse({i for i in range(640) if raw[i] != linked[i]} - fields)
        self.assertEqual([i for i in range(640) if control[i] != raw[i]], [143, 155, 167])
        self.assertEqual(len(doc['target_unwind']['sites']), 9)

    def test_offline_log(self):
        p = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(p.stdout, (PACKET / 'offline.log').read_text())
        self.assertEqual(p.stdout.count('rejected '), 9)
        self.assertTrue(p.stdout.endswith('PASS\n'))


if __name__ == '__main__':
    unittest.main()
