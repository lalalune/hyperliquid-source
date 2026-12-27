"""RE-010-i3925-vaults-lifecycle-whole-calls: interpreted sequences and controls."""
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-i3925-vaults-lifecycle-whole-calls"
BINARY = ROOT / "artifacts/node/115/hl-node"

# One branch of each of seven functions, noticed by the sequence "profit".
CONTROLS = (0x2C3E09D, 0x2C3F6E5, 0x2BDDBEE, 0x44AE831, 0x44AB76E, 0x44AF64C, 0x44A9ACD)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1_000_000, "node #115 is not fetched")
class VaultLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vault_lifecycle_verify", PKT / "verify.py")
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.image = cls.packet.x.load_image()
        cls.cases = {case[0]: case for case in cls.packet.scenarios.all_scenarios()}
        cls.vectors = cls.packet.VECTORS.read_text()

    def test_sequences_give_the_committed_lines(self):
        for name in ("lifecycle", "profit", "insolvent", "random_0"):
            _, lines = self.packet.run(self.image, self.cases[name])
            self.assertIn("\n".join(lines) + "\n", self.vectors, name)

    def test_inverted_branches_are_noticed(self):
        for at in CONTROLS:
            patch = self.packet.inverted(self.image, at)
            self.assertIsNotNone(patch, hex(at))
            _, lines = self.packet.run(self.image, self.cases["profit"], patch, limit=400_000)
            self.assertNotIn("\n".join(lines) + "\n", self.vectors, hex(at))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3925-vaults-lifecycle-whole-calls/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'lifecycle.py', 'records.json', 'vault_scenarios.py', 'verify.py'])
        for row in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = row.split("  ")
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
