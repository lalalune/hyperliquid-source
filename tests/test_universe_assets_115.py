"""Replay of RE-004-node115-universe-assets: stored bodies, windows, relocation fields and corruption controls."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-universe-assets'
SHARD = ROOT / 'research/byte-windows/api7-collectors-match-1226.json'
ELF = ROOT / 'artifacts/node/115/hl-node'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests'))
from byte_progress import compare  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


class UniverseAssets(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / 'census.json').read_text())['records']
        self.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_name_the_records(self):
        history = ReplacedRows(ROOT, json.loads((ROOT / 'research/byte-windows.json').read_bytes()))
        evidence = (PACKET / 'census.json').relative_to(ROOT).as_posix()
        starts = {r['start'] for r in self.records}
        windows = {}
        for row in json.loads(SHARD.read_text())['windows']:
            if row['start'] in starts or row['evidence'] == evidence:
                self.assertNotIn(row['start'], windows)
                windows[row['start']] = history.pinned(row, lambda w: w['evidence'] == evidence)
        self.assertEqual(set(windows), starts)
        for i, r in enumerate(self.records):
            w = windows[r['start']]
            size = r['end'] - r['start']
            self.assertNotIn('comparison_mode', w)
            self.assertEqual((w['end'], w['source']['offset'], w['source']['length']), (r['end'], r['source_offset'], size))
            self.assertEqual(w['source']['body_sha256'], sha(self.bodies[r['source_offset']:][:size]))
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])

    @unittest.skipUnless(ELF.exists(), 'node #115 is not present')
    def test_bodies_and_corruption_controls(self):
        elf = ELF.read_bytes()
        table = int.from_bytes(elf[32:40], 'little')
        segments = [[int.from_bytes(elf[table + 56 * i + k:][:8], 'little') for k in (8, 16, 32)]
                    for i in range(int.from_bytes(elf[56:58], 'little')) if elf[table + 56 * i:][:4] == b'\1\0\0\0']
        for r in self.records:
            size = r['end'] - r['start']
            off = next(o + r['start'] - va for o, va, n in segments if va <= r['start'] < va + n)
            target, body = elf[off:off + size], self.bodies[r['source_offset']:][:size]
            self.assertEqual(sha(target), r['target_body_sha256'])
            got = compare(body, target, r['relocations'])
            self.assertTrue(got['relocation_qualified'])
            self.assertEqual(got['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            fields = {x['offset'] + i for x in r['relocations'] for i in range(4)}
            for at in [i for i in range(size) if i not in fields][::7]:
                bad = bytearray(body)
                bad[at] ^= 1
                self.assertFalse(compare(bytes(bad), target, r['relocations'])['relocation_qualified'], at)
            self.assertFalse(compare(body, target, r['relocations'][1:])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
