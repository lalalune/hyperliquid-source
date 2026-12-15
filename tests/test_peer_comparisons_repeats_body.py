"""Malformed peer evidence must fail closed, never crash or alias a repeat."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from peer_comparisons import NODE115, repeats_body

PACKET = {"target_sha256": NODE115}
OWNER = {"id": "wave-a", "start": 0, "end": 1,
         "target_body_sha256": "a" * 64,
         "source": {"body_sha256": "b" * 64}}


def row(**extra):
    record = {"start": 0, "end": 1, "target_body_sha256": "a" * 64,
              "source_size": 1, "source_body_sha256": "b" * 64,
              "comparison": {"bytes": 1, "relocation_qualified": True}}
    record.update(extra)
    return record


class RepeatsBodyTests(unittest.TestCase):
    def test_identical_rebuild_still_repeats(self):
        self.assertTrue(repeats_body({(0, 1): OWNER}, PACKET, row()))

    def test_non_dict_row_fails_closed_instead_of_crashing(self):
        self.assertFalse(repeats_body({(0, 1): OWNER}, PACKET, ["row"]))
        self.assertFalse(repeats_body({(0, 1): OWNER}, PACKET, None))

    def test_bool_bytes_does_not_alias_a_one_byte_body(self):
        record = row(comparison={"bytes": True, "relocation_qualified": True})
        self.assertFalse(repeats_body({(0, 1): OWNER}, PACKET, record))

    def test_non_dict_prior_candidate_fails_closed(self):
        owner = dict(OWNER, prior_candidate=["not-a-record"])
        record = row(source_body_sha256="c" * 64)
        self.assertFalse(repeats_body({(0, 1): owner}, PACKET, record))

    def test_owner_without_target_hash_fails_closed(self):
        owner = {"source": {"body_sha256": "b" * 64}}
        self.assertFalse(repeats_body({(0, 1): owner}, PACKET, row()))

    def test_relocation_offsets_still_qualify(self):
        record = row(comparison={
            "bytes": 1, "relocation_qualified": False,
            "non_relocation_difference_offsets": [0]})
        self.assertTrue(repeats_body({(0, 1): OWNER}, PACKET, record))


if __name__ == "__main__":
    unittest.main()
