"""Tests for RE-001-node115-abi-encode-b32-string-u64 (node 115, issue 3923)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-abi-encode-b32-string-u64'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402


class AbiEncodeB32StringU64Tests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-abi-encode-b32-string-u64/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertGreaterEqual(len(entries), 7)
        for digest, rel in entries:
            rel = rel.strip().lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn('forbid(unsafe_code)', (PACKET / 'harness/src/main.rs').read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn('1 FDE relocation-qualified, 453 B, 0 non-relocation differences', out)
        self.assertIn('0x169e350 node115-action-wire-domain-169e350', out)
        self.assertIn("rel32 sites into 0x44e67b0 ['0x36c8eef']", out)

    def test_registered_as_dependency(self):
        reg = bp.load_registry(ROOT)
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        ws = [w for w in reg['windows'] if w['id'] == rec['id']]
        self.assertEqual(len(ws), 1)
        w = ws[0]
        self.assertEqual((w['start'], w['end'], w['component'], w['dependency']),
                         (0x44E67B0, 0x44E67B0 + 453, 'foundation', 'vendored-crates'))
        overlap = [o['id'] for o in reg['windows']
                   if o['id'] != w['id'] and o['start'] < w['end'] and w['start'] < o['end']]
        self.assertEqual(overlap, [])


if __name__ == '__main__':
    unittest.main()
