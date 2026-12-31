import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-009-node115-storage-abci-jemalloc-thinlto-byte-matches"
)
EXPECTED_MANIFEST_ENTRIES = ('README.md', 'bodies.bin', 'records.json', 'verify.py')


class TestStorageAbciJemallocThinlto115(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("3/3 relocation-qualified, 836 B (714 raw-equal, 0 100%-raw", res.stdout)
        self.assertIn("storage 0w/0B, abci 3w/836B", res.stdout)
        self.assertIn("4/4 negative controls rejected", res.stdout)

    def test_manifest_sha256(self) -> None:
        manifest = (PACKET_DIR / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES))
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
