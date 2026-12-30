"""RE-004 #3908: spotDeploy's userGenesis arm from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-user-genesis"

LIMITS = "at most 10000 genesis users and 2 anchor tokens are allowed"


class SpotUserGenesis115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_user_genesis_115", PKT / "emulate.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        _img, cls.machine, cls.state = cls.mod.setup()

    def run_arm(self, **kw):
        return self.mod.run_case(self.machine, self.state, self.mod.case(**kw))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-user-genesis/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_the_limits_include_what_is_staged(self):
        # tokens 1 and 4 are staged already
        self.assertEqual(self.run_arm(staged="two", existing=((3, "1"),))[0], "0xee:" + LIMITS)
        self.assertEqual(self.run_arm(staged="two", existing=((4, "8"),))[0], "0xf9:unable to distribute genesis tokens to users")
        self.assertEqual(self.run_arm(staged="two", existing=((4, "4000000"),)), ["done", "2:U=5|1=9,4=4000000|-"])

    def test_a_share_needs_holders(self):
        self.assertEqual(self.run_arm(existing=((1, "3000000"),), staged="-", wallets="none")[0],
                         "0xf9:unable to distribute genesis tokens to users")
        self.assertEqual(self.run_arm(existing=((1, "3000000"),), staged="-"), ["done", "2:-|1=3000000|-"])

    def test_blacklisting_drops_the_balance(self):
        self.assertEqual(self.run_arm(black=(("U", 1), ("U", 0)))[1], "2:HL=7|1=9|-")
        self.assertEqual(self.run_arm(black=(), chain=3)[0], "0x91")


if __name__ == "__main__":
    unittest.main()
