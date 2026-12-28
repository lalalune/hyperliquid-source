"""RE-010-i3925-vaults-linked-whole-calls: interpreted sequences and controls."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-i3925-vaults-linked-whole-calls"
BINARY = ROOT / "artifacts/node/115/hl-node"

# The skip of reduce-only orders, and resting or stored in the cancellation.
CONTROLS = (0x22BB4D8, 0x23CDC53)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1_000_000, "node #115 is not fetched")
class VaultLinked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vault_linked_verify", PKT / "verify.py")
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.image = cls.packet.trading.x.load_image()
        cls.cases = {case[0]: case for case in cls.packet.scenarios.all_scenarios()}
        cls.vectors = cls.packet.VECTORS.read_text()

    def replay(self, name, *args, **options):
        _, lines = self.packet.run(self.image, self.cases[name], *args, **options)
        return "\n".join(lines) + "\n"

    def test_sequences_give_the_committed_lines(self):
        for name in ("parent", "exits_kept", "stored_child", "other_peer"):
            self.assertIn(self.replay(name), self.vectors, name)

    def test_inverted_branches_are_noticed(self):
        for at in CONTROLS:
            patch = self.packet.trading.base.inverted(self.image, at)
            self.assertIsNotNone(patch, hex(at))
            for name in (case[0] for case in self.packet.scenarios.directed()):
                try:
                    if self.replay(name, patch, limit=900_000) not in self.vectors:
                        break
                except Exception:  # The changed code stopped the replay.
                    break
            else:
                self.fail(hex(at))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3925-vaults-linked-whole-calls/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'linked.py', 'linked_scenarios.py', 'records.json', 'verify.py'])
        for row in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = row.split("  ")
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
