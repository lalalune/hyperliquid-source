"""Tests for tools/census_evidence.py own_placements prior-candidate rules."""

import hashlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from census_evidence import own_placements  # noqa: E402


def _registry(root, prior):
    (root / "ev.json").write_text("{}")
    (root / "prior.bin").write_bytes(b"prior")
    window = {
        "id": "node115-x", "start": 10, "end": 20,
        "target_body_sha256": "tgt", "evidence": "ev.json",
        "source": {"body_sha256": "src"}, "prior_candidate": prior,
    }
    return {
        "windows": [window],
        "evidence_sha256": {
            "ev.json": hashlib.sha256(b"{}").hexdigest(),
            "prior.bin": hashlib.sha256(b"prior").hexdigest(),
        },
    }


def _placements(prior):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        result = own_placements(root, _registry(root, prior), "node115-")
        return {(path.name, wid, start, end, digest)
                for path, wid, start, end, digest in result}


def test_prior_for_a_different_window_is_not_an_own_placement():
    # The archived input of a prior candidate whose explicit identity
    # fields name another window/FDE must not be registered as this
    # window's own placement.
    prior = {"id": "node115-other", "start": 99, "end": 120,
             "target_body_sha256": "other", "path": "prior.bin"}
    assert _placements(prior) == {("ev.json", "node115-x", 10, 20, "src")}


def test_prior_for_the_same_window_still_counts():
    prior = {"id": "node115-x", "start": 10, "end": 20,
             "target_body_sha256": "tgt", "path": "prior.bin"}
    assert _placements(prior) == {
        ("ev.json", "node115-x", 10, 20, "src"),
        ("prior.bin", "node115-x", 10, 20, "tgt"),
    }


def test_partial_prior_record_inherits_identity():
    # Records that store only changed fields carry no identity fields;
    # absent fields inherit the registered window (peer_comparisons
    # same_source rule), so the archived input still counts.
    assert ("prior.bin", "node115-x", 10, 20, "tgt") in _placements(
        {"path": "prior.bin"})


def test_chain_stops_at_a_different_window():
    prior = {
        "id": "node115-x", "start": 10, "end": 20,
        "target_body_sha256": "tgt", "evidence": "ev.json",
        "source": {"body_sha256": "mid"},
        "prior_candidate": {"id": "node115-other", "start": 99, "end": 120,
                            "target_body_sha256": "other",
                            "path": "prior.bin"},
    }
    result = _placements(prior)
    assert ("prior.bin", "node115-x", 10, 20, "tgt") not in result
    assert ("ev.json", "node115-x", 10, 20, "mid") in result


def main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
