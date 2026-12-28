"""Tests for RE-001-i3925-vaults-vault-field-serializers (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-vault-field-serializers'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import runpy  # noqa: E402
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet


class VaultsVaultFieldSerializersTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-vault-field-serializers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertGreaterEqual(len(entries), 6)
        for digest, rel in entries:
            rel = rel.strip().lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn('forbid(unsafe_code)', (PACKET.parent / 'RE-001-i3925-vaults-vault-rmp-serialize/harness/src/main.rs').read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn("21 FDEs relocation-qualified, 12708 B, 0 raw-equal, 888 relocation bytes", out)
        self.assertEqual(out.count("s-direct"), 3)

    def test_registered(self):
        reg = bp.load_registry(ROOT)
        reg['windows'] = vaults_before(reg['windows'])
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(len(recs), 21)
        self.assertEqual(sum(r["size"] for r in recs), 12708)
        for rec in recs:
            ws = [w for w in reg["windows"] if w["id"] == rec["id"]]
            self.assertEqual(len(ws), 1)
            w = ws[0]
            self.assertEqual((w["start"], w["end"], w["component"]), (rec["start"], rec["end"], "vaults"))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            overlap = [o["id"] for o in reg["windows"]
                       if o["id"] != w["id"] and o["start"] < w["end"] and w["start"] < o["end"]]
            self.assertEqual(overlap, [])


if __name__ == '__main__':
    unittest.main()
