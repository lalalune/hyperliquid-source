import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3917-bridge-tag6-unlock-encoder'
sys.path.insert(0, str(ROOT / 'tools'))

from byte_progress import load_registry
from elf_index import sections
from verify_packets import parse_manifest, resolved

START, END = 0x44ea040, 0x44ea7f4


def target_body():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = [s for s in sections(image) if s['name'] == '.text'][0]
    off = text['offset'] + START - text['address']
    return image[off:off + END - START]


class TestBridgeI3917Tag6UnlockEncoder115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / 'records.json').read_text())
        self.harness = self.records['builds']['harness']

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-tag6-unlock-encoder/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness_min/Cargo.lock', 'harness_min/Cargo.toml', 'harness_min/src/main.rs', 'offline.log', 'records.json', 'unlock.o.bin', 'unlock.placed.bin', 'verify.py'])
        rows = parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(rows), 9)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_unlinked_body_equal_outside_relocations(self):
        body = (PACKET / 'unlock.o.bin').read_bytes()
        target = target_body()
        self.assertEqual(len(body), len(target))
        mask = set()
        for r in self.harness['relocations']:
            mask.update(range(r['offset'], r['offset'] + 4))
        self.assertEqual(len(self.harness['relocations']), 32)
        self.assertEqual([i for i in range(len(body)) if i not in mask and body[i] != target[i]], [])
        self.assertEqual(self.records['builds']['harness_min']['non_relocation_differences'], 190)

    def test_placement_reproduces_target(self):
        body = bytearray((PACKET / 'unlock.o.bin').read_bytes())
        for r in self.harness['relocations']:
            dest = int(r['destination'], 16)
            struct.pack_into('<i', body, r['offset'], dest + r['addend'] - (START + r['offset']))
        target = target_body()
        self.assertEqual(bytes(body), target)
        self.assertEqual((PACKET / 'unlock.placed.bin').read_bytes(), target)

    def test_registry_window(self):
        windows = [w for w in load_registry(ROOT)['windows'] if w['start'] < END and START < w['end']]
        self.assertEqual([w['id'] for w in windows], ['node115-i3917-bridge-unlock-44ea040'])
        w = windows[0]
        self.assertEqual((w['start'], w['end'], w['component']), (START, END, 'bridge'))
        self.assertEqual(w['target_body_sha256'], hashlib.sha256(target_body()).hexdigest())
        self.assertIsNone(w['relocations'])


if __name__ == '__main__':
    unittest.main()
