"""RE-004 #3908: spotDeploy's genesis arm from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-genesis"


class SpotGenesis115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_genesis_115", PKT / "emulate.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        _img, cls.machine, cls.state = cls.mod.setup()

    def run_genesis(self, **kw):
        cells = self.mod.run_case(self.machine, self.state, self.mod.case(**kw))
        return dict(zip(self.mod.HEADER[-len(cells):], cells))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-genesis/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_the_total_is_checked_before_hyperliquidity(self):
        short = str(self.mod.S + 1)
        self.assertEqual(self.run_genesis(genesis="hl_none", text=short)["outcome"], "0xf9:genesis max supply incorrect")
        self.assertIn("at least 1%", self.run_genesis(genesis="hl_none")["outcome"])

    def test_a_blacklisted_user_is_counted_but_not_paid(self):
        row = self.run_genesis(genesis="blocked", wallets="none")
        self.assertEqual(row["outcome"], "done")
        self.assertEqual(row["credited"], "U:2,HL:2")

    def test_holders_of_the_staked_token_are_weighted_by_stake(self):
        by_balance = self.run_genesis(genesis="one", wallets="ties", delegated="some")
        by_stake = self.run_genesis(genesis="one", wallets="ties", delegated="some", native="1")
        self.assertIn("C:", by_balance["credited"])
        self.assertNotIn("C:", by_stake["credited"])


if __name__ == "__main__":
    unittest.main()
