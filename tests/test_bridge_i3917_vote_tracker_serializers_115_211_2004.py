"""Regression: test_bridge_i3917_vote_tracker_serializers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_vote_tracker_serializers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'buffered_deposit_vote.o.bin', 'buffered_deposit_votes_struct.o.bin', 'buffered_vote.o.bin', 'buffered_votes_h256.o.bin', 'buffered_votes_sig.o.bin', 'buffered_votes_struct.o.bin', 'buffered_votes_unit.o.bin', 'deposit_row136.o.bin', 'deposit_vote.o.bin', 'deposit_votes_struct.o.bin', 'hsc_policy.o.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml.in', 'probe/base/Cargo.toml', 'probe/base/l1_map.control.rs', 'probe/base/src/l1_map.rs', 'probe/base/src/lib.rs', 'probe/lib.rs', 'probe/main.rs', 'records.json', 'register.py', 'validator_set_row48_a.o.bin', 'validator_set_row48_b.o.bin', 'validator_set_votes_sig.o.bin', 'validator_set_votes_unit.o.bin', 'verify.py', 'withdrawal_row104_a.o.bin', 'withdrawal_row104_b.o.bin', 'withdrawal_vote.o.bin', 'withdrawal_votes_h256.o.bin', 'withdrawal_votes_struct.o.bin']", src)
if __name__ == "__main__":
    unittest.main()
