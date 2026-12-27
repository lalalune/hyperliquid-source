import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i11358-locus-ust-removal"
ARTIFACT = ROOT / "artifacts/node/115/hl-node"


class LocusUstRemoval(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['research/work-items/RE-010-i11358-locus-ust-removal/README.md', 'research/work-items/RE-010-i11358-locus-ust-removal/check.py', 'research/work-items/RE-010-i11358-locus-ust-removal/follow.py', 'research/work-items/RE-010-i11358-locus-ust-removal/functions.tsv', 'research/work-items/RE-010-i11358-locus-ust-removal/offline.log', 'research/work-items/RE-010-i11358-locus-ust-removal/reach.tsv', 'research/work-items/RE-010-i11358-locus-ust-removal/sites.tsv', 'tests/test_locus_ust_removal_115.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest, path)

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone unavailable")
    def test_search(self):
        if ARTIFACT.stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("none lowers it on a map with 0x60-byte entries", run.stdout)
        self.assertIn("3 controls: real removals are reported", run.stdout)


if __name__ == "__main__":
    unittest.main()
