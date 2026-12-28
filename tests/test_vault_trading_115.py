"""RE-010-i3925-vaults-trading-whole-calls: interpreted sequences and controls."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-i3925-vaults-trading-whole-calls"
BINARY = ROOT / "artifacts/node/115/hl-node"

# Branches that no sequence without positions and orders notices.
CONTROLS = (0x2C408BA, 0x2C40D1B, 0x44ABDFC)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1_000_000, "node #115 is not fetched")
class VaultTrading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vault_trading_verify", PKT / "verify.py")
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.image = cls.packet.x.load_image()
        cls.cases = {case[0]: case for case in cls.packet.scenarios.all_scenarios()}
        cls.vectors = cls.packet.VECTORS.read_text()

    def test_sequences_give_the_committed_lines(self):
        for name in ("one_side", "reused_slot", "own_quote", "spot"):
            _, lines = self.packet.run(self.image, self.cases[name])
            self.assertIn("\n".join(lines) + "\n", self.vectors, name)

    def test_inverted_branches_are_noticed(self):
        for at in CONTROLS:
            patch = self.packet.base.inverted(self.image, at)
            self.assertIsNotNone(patch, hex(at))
            _, lines = self.packet.run(self.image, self.cases["orders"], patch, limit=600_000)
            self.assertNotIn("\n".join(lines) + "\n", self.vectors, hex(at))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3925-vaults-trading-whole-calls/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'records.json', 'trading.py', 'trading_scenarios.py', 'verify.py'])
        for row in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = row.split("  ")
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
