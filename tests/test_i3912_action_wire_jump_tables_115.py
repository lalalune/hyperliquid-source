"""#3912 data coverage, anchored by archived Rust PC32 table entries."""
import hashlib
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-010-i3912-action-wire-jump-tables'
SHARD = ROOT / 'research/data-windows/fp-action-wire-jump-tables.json'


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


class ActionWireJumpTables(unittest.TestCase):
    def test_target_and_corruptions(self):
        run = subprocess.run([sys.executable, '-B', str(P / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (P / 'offline.log').read_text())
        self.assertIn('31 arrays, 1632 bytes, 124 controls rejected', run.stdout)

    def test_user_and_table_bases(self):
        index = json.loads((ROOT / 'research/data-windows.json').read_bytes())
        self.assertEqual(index['shards'].count(SHARD.relative_to(ROOT).as_posix()), 1)
        for path in (SHARD, P / 'tables.json', P / 'tables.bin'):
            self.assertEqual(index['evidence_sha256'][path.relative_to(ROOT).as_posix()], sha256(path.read_bytes()).hexdigest())
        rows = json.loads((P / 'tables.json').read_bytes())['tables']
        windows = json.loads(SHARD.read_bytes())['data_windows']
        raw = (P / 'tables.bin').read_bytes()
        self.assertEqual([r['address'] for r in rows[10:13]], [0x5ec7f0, 0x5ec840, 0x5eca14])
        self.assertEqual([len(r['entries']) for r in rows], [15, 15] + [15, 15, 5] * 2 + [15, 6] + [4] * 5 + [7] * 4
                         + [15, 15, 15, 11, 15, 15, 15, 12, 4, 92, 15, 15])
        reader = rows[-1]
        self.assertEqual((reader['address'], reader['user'], reader['operand']), (0x5dff48, 0x20f00b0, 423))
        self.assertEqual(reader['entries'], [436, 1601, 1601, 651] + [1601] * 7 + [729, 520, 591, 573])
        at = 0
        for row, w in zip(rows, windows, strict=True):
            self.assertEqual((w['component'], w['section'], w['address']), ('action-wire', '.rodata', row['address']))
            self.assertEqual((row['offset'], w['source']['offset']), (at, at))
            data = raw[at:at+w['size']]
            self.assertEqual(sha256(data).hexdigest(), w['target_body_sha256'])
            self.assertEqual([w['address'] + delta - row['user'] for delta, in struct.iter_unpack('<i', data)], row['entries'])
            at += len(data)
        self.assertEqual(at, len(raw))

    def test_manifest(self):
        entries = manifest_entries((P / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(P).as_posix() for p in P.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((P / name).read_bytes()).hexdigest(), digest, name)
