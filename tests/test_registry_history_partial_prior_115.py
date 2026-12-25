"""packet_row/renamed_row must step over a partial prior_candidate.

Some packets keep only the fields that changed in prior_candidate
(evidence/relocations/source, no id/start/end); over a hundred live
registry rows have that form.  ReplacedRows.chain reconstructs the
replaced row from the fields kept, but packet_row handed the partial
prior to packet_files.previous (KeyError: 'start') or compared its
missing start/end against the row, and renamed_row did the same, so
neither could step back to the packet's row for such a window.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import registry_history  # noqa: E402


def row(relocations):
    return {
        "id": "node115-example-0000000",
        "target": "node115",
        "start": 0x1000,
        "end": 0x1010,
        "target_body_sha256": "ab" * 32,
        "component": "foundation",
        "evidence": "research/work-items/RE-000-later/comparison.json",
        "source": {"encoding": "binary", "path": "later.bin", "body_sha256": "ab" * 32},
        "relocations": relocations,
        "prior_candidate": {
            "evidence": "research/work-items/RE-000-example/records.json",
            "relocations": None,
            "source": {"encoding": "binary", "path": "original.bin", "body_sha256": "ab" * 32},
        },
    }


MEASURED = {"raw_equal_bytes": 16, "relocation_qualified": True}


class PartialPrior(unittest.TestCase):
    def test_packet_row_steps_over_partial_prior(self):
        with mock.patch.object(registry_history.packet_files, "measure",
                               return_value=MEASURED):
            got = registry_history.packet_row(
                self, row({"path": "x", "pointer": ["records", 0, "relocations"]}),
                "RE-000-example")
        self.assertEqual(got["id"], "node115-example-0000000")
        self.assertEqual((got["start"], got["end"]), (0x1000, 0x1010))
        self.assertEqual(got["source"]["path"], "original.bin")

    def test_packet_row_without_relocations_steps_over_partial_prior(self):
        got = registry_history.packet_row(self, row(None), "RE-000-example")
        self.assertEqual(got["source"]["path"], "original.bin")
        self.assertEqual(got["start"], 0x1000)

    def test_renamed_row_steps_over_partial_prior(self):
        with mock.patch.object(registry_history.packet_files, "measure",
                               return_value=MEASURED):
            got = registry_history.renamed_row(
                self, row(None), "RE-000-example")
        self.assertEqual(got["id"], "node115-example-0000000")
        self.assertEqual(got["source"]["path"], "original.bin")


if __name__ == "__main__":
    unittest.main()
