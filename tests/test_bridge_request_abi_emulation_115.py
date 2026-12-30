"""RE-011 #3917: BridgeRequest all-8-tags + to_agent_payload differential emulation."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-bridge-request-abi-emulation"


class BridgeRequestAbiEmulation115(unittest.TestCase):
    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs the #115 binary")
    def test_verify_all_8_tags_and_10_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("24 inner_hash vectors (all 8 tags 0..=7)", run.stdout)
        self.assertIn("24 to_agent_payload vectors (all 4 chains)", run.stdout)
        self.assertIn("10/10 byte-patch controls alter output", run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-bridge-request-abi-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'agent_vectors.tsv', 'offline.log', 'vectors.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs the #115 binary")
    def test_corrupted_vectors_tsv_rejected(self):
        orig = (PACKET / "vectors.tsv").read_text()
        try:
            lines = orig.splitlines()
            bad = lines[1][:-1] + ("0" if not lines[1].endswith("0") else "1")
            (PACKET / "vectors.tsv").write_text("\n".join([lines[0], bad] + lines[2:]) + "\n")
            run = subprocess.run(
                [sys.executable, "-B", str(PACKET / "verify.py")],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(run.returncode, 0, "corrupted vectors.tsv must fail")
        finally:
            (PACKET / "vectors.tsv").write_text(orig)


if __name__ == "__main__":
    unittest.main()
