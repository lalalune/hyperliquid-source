"""Cyclic prior_candidate histories must fail, not loop, in packet_files."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import packet_files


def cyclic_row():
    row = {"id": "w1", "target": "node115", "start": 16, "end": 32,
           "target_body_sha256": "0" * 64,
           "evidence": "research/work-items/other-packet/records.json"}
    # A reference cycle through the records cache returns the same
    # object, exactly as this self-reference does.
    row["prior_candidate"] = row
    return row


class CyclicHistoryTests(unittest.TestCase):
    def test_own_records_refuses_a_cycle(self):
        with self.assertRaisesRegex(ValueError, "history cycles"):
            packet_files.own_records("w", {"windows": [cyclic_row()]})

    def test_as_registered_refuses_a_cycle(self):
        with self.assertRaisesRegex(ValueError, "history cycles"):
            packet_files.as_registered([cyclic_row()], "some-packet")

    def test_acyclic_history_still_walks(self):
        row = cyclic_row()
        del row["prior_candidate"]
        self.assertEqual(
            packet_files.own_records("w", {"windows": [row]}),
            {(row["evidence"], 16, 32)})


if __name__ == "__main__":
    unittest.main()
