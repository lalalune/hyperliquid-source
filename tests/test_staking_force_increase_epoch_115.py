"""Replay of RE-008-node115-force-increase-epoch: stored body, relocations, unwind data and corruption controls."""
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-force-increase-epoch'
SHARD = ROOT / 'research/byte-windows/five-staking-1225.json'
ELF = ROOT / 'artifacts/node/115/hl-node'


class ForceIncreaseEpoch(unittest.TestCase):
    def setUp(self):
        self.model = json.loads((PACKET / 'records.json').read_text())['models'][0]
        self.body = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        names = set()
        for line in lines:
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
            names.add(name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(names, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-force-increase-epoch/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/jem.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/sign.rs', 'harness/src/snapshots.rs', 'offline.log', 'records.json', 'verify.py'])

    def test_window(self):
        window = next(w for w in json.loads(SHARD.read_text())['windows'] if w['start'] == 0x36c93c0)
        self.assertEqual((window['end'] - window['start'], window['component']), (4584, 'staking'))
        self.assertNotIn('comparison_mode', window)
        prior = window.get('prior_candidate') or window
        self.assertEqual(prior['source']['body_sha256'], hashlib.sha256(self.body).hexdigest())
        self.assertEqual(window['target_body_sha256'], self.model['target_body_sha256'])

    def test_static_fields_name_one_object(self):
        # the lazy value at 0x64f01c0 and its Once state 0x18 bytes later have one section symbol
        bases = {int(f['target'], 16) - f['addend'] - 4 for f in self.model['fields'] if f['symbol'].endswith('9ARGUMENTS')}
        self.assertEqual(bases, {0x64f01c0})

    @unittest.skipUnless(ELF.exists(), 'node #115 is not present')
    def test_every_other_byte_is_equal(self):
        elf = ELF.read_bytes()
        start = int.from_bytes(elf[32:40], 'little')
        for i in range(int.from_bytes(elf[56:58], 'little')):
            p = elf[start + 56 * i:start + 56 * i + 56]
            off, va, size = (int.from_bytes(p[k:k + 8], 'little') for k in (8, 16, 32))
            if int.from_bytes(p[:4], 'little') == 1 and va <= 0x36c93c0 < va + size:
                target = elf[off + 0x36c93c0 - va:off + 0x36c93c0 - va + 4584]
        self.assertEqual(hashlib.sha256(target).hexdigest(), self.model['target_body_sha256'])
        fields = {k for f in self.model['fields'] for k in range(f['offset'], f['offset'] + 4)}
        self.assertEqual(len(fields), 256)
        self.assertEqual([k for k in range(4584) if target[k] != self.body[k] and k not in fields], [])
        self.assertEqual(sum(a == b for a, b in zip(target, self.body)), self.model['raw_equal'])

    @unittest.skipUnless(ELF.exists(), 'node #115 is not present')
    def test_replay_and_corruption_controls(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('0x36c93c0 4584 bytes 4359 raw equal 64 fields', out.stdout)
        self.assertTrue(re.search(r'controls rejected: 8 not applicable: 1$', out.stdout.strip()), out.stdout)


if __name__ == '__main__':
    unittest.main()
