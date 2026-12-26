"""Tests for RE-001-i3925-vaults-vault-drop-glue (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-vault-drop-glue'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402

COPIES = [0x30253C0, 0x34AA630, 0x3D09140, 0x3F37F80, 0x44E0B60]


class VaultsVaultDropGlueTests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertEqual({rel.strip().lstrip("*") for _, rel in entries}, {'bodies.bin', 'control.py', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/base/src/vault.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/consume.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/vault_new.rs', 'offline.log', 'README.md', 'records.json', 'register.py', 'verify.py'})
        for digest, rel in entries:
            rel = rel.strip().lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn('forbid(unsafe_code)', (PACKET / 'harness/l1/src/lib.rs').read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn('5 FDEs relocation-qualified, 1835 B, 0 non-relocation differences', out)
        self.assertEqual(out.count('bit_flips_rejected\': 335'), 5)

    def test_registered(self):
        reg = bp.load_registry(ROOT)
        recs = json.loads((PACKET / 'records.json').read_text())['records']
        self.assertEqual([r['start'] for r in recs], COPIES)
        self.assertEqual(len({tuple(r['target_relocation_destinations']) for r in recs}), 1)
        for rec in recs:
            ws = [w for w in reg['windows'] if w['id'] == rec['id']]
            self.assertEqual(len(ws), 1)
            w = ws[0]
            # Drop glue is sysroot:core by the owners-packet convention; RE-001-i3925-vaults-function-inventory moved it.
            self.assertEqual((w['start'], w['end'], w['component'], w.get('dependency')), (rec['start'], rec['end'], 'foundation', 'rust-core'))
            self.assertEqual(w['target_body_sha256'], rec['target_body_sha256'])
            overlap = [o['id'] for o in reg['windows']
                       if o['id'] != w['id'] and o['start'] < w['end'] and w['start'] < o['end']]
            self.assertEqual(overlap, [])


if __name__ == '__main__':
    unittest.main()
