"""RE-010 #3919: archived exchange body comparisons, one line per packet."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_exchange_three_bodies_115 as shared


class ExchangeBodies(unittest.TestCase):
    check = shared.ExchangeThreeBodies.check
    setUpClass = classmethod(shared.ExchangeThreeBodies.setUpClass.__func__)

    def test_token_action(self):
        self.check("RE-010-node115-exchange-token-action", [0x2c6bbf0], 745)

    def test_hash_notice(self):
        self.check("RE-010-node115-exchange-hash-notice", [0x5a6c8f0], 715)

    def test_target_delta(self):
        self.check("RE-010-node115-exchange-target-delta", [0x36a0fe0], 839)

    def test_accrue(self):
        self.check("RE-010-node115-exchange-accrue", [0x36a0200], 1709)

    def test_bole_order(self):
        self.check("RE-010-node115-exchange-bole-order", [0x2c80670, 0x5a31270], 1946, 973)

    def test_validator_action(self):
        self.check("RE-010-node115-exchange-validator-action", [0x54ccef0, 0x54cd440], 2718)

    def test_question_outcome(self):
        self.check("RE-010-node115-exchange-question-outcome", [0x5554660, 0x5554e80], 4156)


if __name__ == "__main__":
    unittest.main()
