"""RE-004 #3908: a spotSend whose new-account fee is paid, run from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-send-fee-paid"


def load():
    spec = importlib.util.spec_from_file_location("spot_send_fee_paid_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SpotSendFeePaid115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.image, _blob = cls.mod.B.load()
        cls.body = cls.mod.make_body(cls.image)

    def run_case(self, state, token, amount, dest=None):
        m = self.mod
        result, after = m.run(self.body, m.STATES[state], token, amount, dest or m.N)
        return result, (after.split("\t") if after else None)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-send-fee-paid/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_usdc_fee_goes_to_token_fees_collected(self):
        result, a = self.run_case("q_usdc", "USDC", "1")
        self.assertEqual(result, "tag:0x1a2")
        # 1 USDC fee (1e8 units) and 1 USDC sent; the fee accrues -100 and lands in +0x5b0
        self.assertEqual(a[3].split(",")[0], "0=800000000:100000000:0")
        self.assertEqual(a[4:], ["0=100000000:0:0", "-200/0", "100/0", "0=100000000"])

    def test_abc_fee_sets_entry_ntl(self):
        """Non-USDC fee: debit with price 10^(8 - sz) through 0x434f660, no accrual without a price."""
        result, a = self.run_case("q_abc", "USDC", "0")
        self.assertEqual(result, "tag:0x1a2")
        self.assertIn("2=400:0:400000000", a[3])
        self.assertEqual(a[5:], ["0/0", "0/0", "2=100"])

    def test_sent_token_alone_pays_when_it_is_a_quote_token(self):
        result, a = self.run_case("q_usdc_abc", "USDC", "9")
        self.assertEqual(result, "tag:0x105")
        self.assertEqual((bytes.fromhex(a[1]).decode(), a[2], a[4]), ("USDC", "0=100000000", "absent"))

    def test_no_quote_token_names_the_example_text(self):
        result, a = self.run_case("q_off", "USDC", "1")
        self.assertEqual((result, bytes.fromhex(a[1]).decode(), a[2]),
                         ("tag:0x105", "quote token (e.g., 1 USDC or USDT)", "-"))

    def test_paying_clears_the_senders_mark(self):
        m = self.mod
        _result, a = self.run_case("q_unpaid", "USDC", "1", m.K)
        self.assertEqual(a[5], "-200/0")

    def test_sz_above_usdc_wei_panics(self):
        result, _ = self.run_case("q_abc_sz9", "USDC", "1")
        self.assertTrue(result.startswith("panic:overflow@"), result)


if __name__ == "__main__":
    unittest.main()
