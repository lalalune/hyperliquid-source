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


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class LimitsReload(unittest.TestCase):
    def test_complete_packet(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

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
