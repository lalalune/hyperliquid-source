"""Recognize a second experiment on an existing #115 census body."""

import json
import sys
from pathlib import Path

_TOOLS = str(Path(__file__).resolve().parent)
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)
import byte_progress

NODE115 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OVERLAP = "research/work-items/RE-006-node115-btree-registry-overlap/overlap.json"


def owned_bodies(root, prefix, registry=None):
    if registry is None:
        path = root / "research/byte-windows.json"
        if not path.is_file():
            return {}
        registry = byte_progress.load_registry(root, "research/byte-windows.json")
    return {(w["start"], w["end"]): w for w in registry["windows"]
            if w["target"] == "node115" and w["id"].startswith(prefix)
            and w.get("comparison_mode") != "extent-mismatch"}


def corroborated_rows(root, owned):
    """Peer rows that the RE-006 overlap accounting lists as one owned window.

    RE-006-node115-btree-registry-overlap names, for each BTreeMap byte-match
    row, the registered windows with the identical extent; those packets keep
    their own records unchanged. A listing counts only while the named window
    is still owned with that extent. Keys are (work item, start, end).
    """
    path = Path(root) / OVERLAP
    if not owned or not path.is_file():
        return {}
    accepted = {}
    for packet in json.loads(path.read_text())["packets"]:
        for row in packet["rows"]:
            key = int(row["start"], 16), int(row["end"], 16)
            owner = owned.get(key)
            if owner and owner["id"] in row["registered_exact"]:
                accepted[(packet["work_item"],) + key] = owner
    return accepted


def same_source(owner, digest):
    """A linked placement can supersede the very same unlinked body."""
    if digest == owner["source"]["body_sha256"]:
        return True
    prior = owner.get("prior_candidate")
    if not prior or not digest:
        return False
    # Some records store only the fields changed during linking. Explicit
    # identity fields must still describe the registered target interval.
    return (all(prior.get(key, owner[key]) == owner[key]
                for key in ("id", "start", "end", "target_body_sha256"))
            and prior.get("source", {}).get("body_sha256") == digest)


def repeats_body(owned, packet, row):
    """A failed attempt or an identical rebuild does not claim another range.

    This only affects scans of peer evidence. Registry intervals and counts
    are checked independently, including overlaps with any other owner.
    """
    if not owned or not isinstance(packet, dict) or packet.get("target_sha256") != NODE115:
        return False
    start, end = row.get("start"), row.get("end")
    if (type(start) is not int or type(end) is not int or "comparison" not in row
            or "id" in row or "source_length" in row):
        return False
    owner = owned.get((start, end))
    if not owner or row.get("target_body_sha256") != owner["target_body_sha256"]:
        return False
    size, digest = row.get("source_size"), row.get("source_body_sha256")
    if type(size) is not int or size <= 0 or not isinstance(digest, str) or len(digest) != 64:
        return False
    if any(c not in "0123456789abcdef" for c in digest):
        return False
    result = row["comparison"]
    if result is None:
        return size != end - start
    if not isinstance(result, dict) or result.get("bytes") != size or size != end - start:
        return False
    if result.get("relocation_qualified") is False:
        offsets = result.get("non_relocation_difference_offsets")
        return (isinstance(offsets, list) and bool(offsets)
                and all(type(i) is int and 0 <= i < size for i in offsets))
    return result.get("relocation_qualified") is True and same_source(owner, digest)
