"""Tests for RE-001-i3925-vaults-perp-dex-state-json (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-perp-dex-state-json'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import runpy  # noqa: E402
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet


class VaultsPerpDexStateJsonTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-perp-dex-state-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertGreaterEqual(len(entries), 8)
        for digest, rel in entries:
            rel = rel.strip().lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn('forbid(unsafe_code)', (PACKET / 'harness/src/main.rs').read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn('1/1 FDE relocation-qualified, 357 B, 0 non-relocation differences', out)
        self.assertIn('masked occurrences in target: 1', out)
        self.assertIn("'bit_flips_rejected': 321", out)
        self.assertIn("'reloc_shifts_rejected': 9", out)

    def test_registered(self):
        reg = bp.load_registry(ROOT)
        reg['windows'] = vaults_before(reg['windows'])
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        ws = [w for w in reg['windows'] if w['id'] == rec['id']]
        self.assertEqual(len(ws), 1)
        w = ws[0]
        self.assertEqual((w['start'], w['end'], w['component']), (0x2F13010, 0x2F13010 + 357, 'vaults'))
        self.assertEqual(w['target_body_sha256'], rec['target_body_sha256'])
        overlap = [o['id'] for o in reg['windows'] if o['id'] != w['id'] and o['start'] < w['end'] and w['start'] < o['end']]
        self.assertEqual(overlap, [])


if __name__ == '__main__':
    unittest.main()
