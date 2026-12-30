import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-node115-transport-mapped-inventory"
VERIFY_PY = PACKET_DIR / "verify.py"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"


class TransportMappedInventory115Tests(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_PY), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS:", proc.stdout)
        self.assertIn("6/6 negative controls rejected", proc.stdout)

    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-transport-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'dependency_windows.tsv', 'excluded_caller_inliners.tsv', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py', 'vtables.tsv'])
        self.assertTrue(MANIFEST.is_file(), "Missing MANIFEST.sha256")
        entries = []
        for raw_line in MANIFEST.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest entry: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")
            entries.append(rel)
        self.assertGreaterEqual(len(entries), 8)


if __name__ == "__main__":
    unittest.main()
