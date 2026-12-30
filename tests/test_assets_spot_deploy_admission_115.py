"""RE-004 #3908: the checks of spotDeploy's handler 0x2948700 and its registerSpot arm, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-deploy-admission"


class SpotDeployAdmission115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_deploy_admission_115", PKT / "emulate.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.machine = cls.mod.setup()

    def outcome(self, action, a=0, b=0, sender="U", universe="three", switch="0", flags="00", klass="-", outcomes="-"):
        op = (self.mod.ACTIONS.index(action), a, b, sender, universe, switch, flags, klass, outcomes, "open")
        return self.mod.run_case(*self.machine, op)[0]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-deploy-admission/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_order_of_the_checks(self):
        # token 2 is U's; V is refused by the owner check before its class is looked at
        self.assertEqual(self.outcome("freezeUser", 2, sender="V", switch="1", klass="3"), "0x108")
        self.assertEqual(self.outcome("freezeUser", 2, sender="V", klass="3", outcomes="link"), "0xef")
        self.assertEqual(self.outcome("freezeUser", 2, klass="3", outcomes="link"), "0x185")
        self.assertEqual(self.outcome("freezeUser", 2, outcomes="link"), "0x191:action not allowed for outcome deploy")
        self.assertEqual(self.outcome("freezeUser", 2), "admitted")

    def test_a_validator_acts_for_tokens_without_a_deployer(self):
        self.assertEqual(self.outcome("genesis", 5, sender="W"), "admitted")
        self.assertEqual(self.outcome("genesis", 5, sender="U"), "0xef")
        self.assertEqual(self.outcome("genesis", 2, sender="W"), "0xef")

    def test_classes(self):
        got = {(k, f): self.outcome("registerToken", klass=k, flags=f) for k in "012345" for f in ("00", "01", "10")}
        refused = {key for key, value in got.items() if value == "0x185"}
        self.assertEqual(refused, {("3", "00"), ("3", "10"), ("4", "00"), ("4", "01"), ("5", "00"), ("5", "10")})

    def test_pair_indices_end_at_9999(self):
        self.assertEqual(self.outcome("registerHyperliquidity", 9999, universe="long"), "admitted")
        self.assertEqual(self.outcome("registerHyperliquidity", 10000, universe="long"), "0x66:10000")


if __name__ == "__main__":
    unittest.main()
