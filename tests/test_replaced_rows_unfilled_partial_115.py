"""unfilled() must step over a partial prior_candidate, as chain() does.

Some relocation packets keep only the fields that changed in
prior_candidate (evidence/relocations/source); 15 live registry rows have
that form under a -relocations-waveN packet.  unfilled() compared the
partial prior's missing id/start/end against the row and raised
"replaced row has another id" instead of returning the row as it was
before the relocation fields were filled.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replaced_rows  # noqa: E402


def row():
    return {
        "id": "node115-example-0000000",
        "target": "node115",
        "start": 0x1000,
        "end": 0x1010,
        "target_body_sha256": "ab" * 32,
        "component": "foundation",
        "evidence": "research/work-items/RE-000-example-relocations-wave3/comparison.json",
        "source": {"encoding": "binary", "path": "filled.bin", "body_sha256": "ab" * 32},
        "relocations": {"path": "x", "pointer": ["records", 0, "relocations"]},
        "prior_candidate": {
            "evidence": "research/work-items/RE-000-example/records.json",
            "relocations": None,
            "source": {"encoding": "binary", "path": "original.bin", "body_sha256": "cd" * 32},
        },
    }


class UnfilledPartialPrior(unittest.TestCase):
    def test_partial_prior_is_reconstructed(self):
        before = replaced_rows.unfilled(row())
        self.assertEqual(before["id"], "node115-example-0000000")
        self.assertEqual((before["start"], before["end"]), (0x1000, 0x1010))
        self.assertEqual(before["evidence"],
                         "research/work-items/RE-000-example/records.json")
        self.assertEqual(before["source"]["path"], "original.bin")
        self.assertIsNone(before["relocations"])
        self.assertNotIn("prior_candidate", before)


if __name__ == "__main__":
    unittest.main()
