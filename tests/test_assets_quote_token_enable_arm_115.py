"""RE-004 #3908: spotDeploy's enableQuoteToken arm 0x2c52d30, run from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-quote-token-enable-arm"


def load():
    spec = importlib.util.spec_from_file_location("quote_token_enable_arm_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class QuoteTokenEnableArm115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        _img, cls.m, cls.state = cls.mod.setup()
        cls.states = {s[0]: s for s in cls.mod.STATES}

    def case(self, st, token, price="1", stake=0x1A2):
        return self.mod.run_case(self.m, self.state, self.states[st], (token, price, stake), 7)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-quote-token-enable-arm/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_enabled_with_the_block_time(self):
        got = self.case("base_U", 2)
        self.assertEqual(got[:5], ("enabled", "U/1", "1,1", "1", "2=0"))
        self.assertEqual(got[5], "2=" + got[6])

    def test_one_quote_token_per_sender(self):
        self.assertEqual(self.case("aq_U", 2)[:2], ("enabled", "U/4"))
        self.assertEqual(self.case("aq_U", 3)[0], "0xee:can deploy at most one quote token")
        self.assertEqual(self.case("nq_U_validator", 12)[1], "U/4")
        self.assertEqual(self.case("nq_U", 12)[1], "U/1")

    def test_price_band(self):
        self.assertEqual(self.case("base_U", 2, "1.2")[0], "enabled")
        self.assertEqual(self.case("base_U", 2, "1.2+1")[:3], ("0xee:quote token price too far from 1", "U/1", "1"))
        self.assertEqual(self.case("base_U", 2, "0.8")[0], "enabled")
        self.assertEqual(self.case("base_U", 2, "0.8-1")[:3], ("0xee:quote token price too far from 1", "U/1", "1,1"))

    def test_refusals_in_order(self):
        self.assertEqual(self.case("off_U", 2)[0], "0x10a")
        self.assertEqual(self.case("base_U", 999)[0], "panic:panic l1/src/spot_meta.rs:119:33")
        self.assertEqual(self.case("base_U", 4)[0], "0xee:quote token must have USDC pair")
        self.assertEqual(self.case("base_U", 2, stake=0x11A)[0], "0x11a")
        self.assertEqual(self.case("short_U", 9)[0], "panic:bounds l1/src/books.rs:14:16")
        self.assertEqual(self.case("a_empty_U", 2)[:3], ("0xee:quote token has empty book side", "U/1", "-"))
        self.assertEqual(self.case("b_empty_U", 2)[:3], ("0xee:quote token has empty book side", "U/1", "1"))
        self.assertEqual(self.case("base_U", 8)[0], "panic:panic l1/src/spot_meta.rs:1055:9")
        self.assertEqual(self.case("base_U", 10)[0], "0x101")


if __name__ == "__main__":
    unittest.main()
