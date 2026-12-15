"""Recognize a second experiment on an existing #115 census body."""

import json

NODE115 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def owned_bodies(root, prefix, registry=None):
    if registry is None:
        path = root / "research/byte-windows.json"
        if not path.is_file():
            return {}
        registry = json.loads(path.read_bytes())
    return {(w["start"], w["end"]): w for w in registry["windows"]
            if w["target"] == "node115" and w["id"].startswith(prefix)
            and w.get("comparison_mode") != "extent-mismatch"}


def same_source(owner, digest):
    """A linked placement can supersede the very same unlinked body."""
    if type(owner) is not dict:
        return False
    source = owner.get("source")
    if type(source) is dict and digest == source.get("body_sha256"):
        return True
    prior = owner.get("prior_candidate")
    if type(prior) is not dict or not digest:
        return False
    # Some records store only the fields changed during linking. Explicit
    # identity fields must still describe the registered target interval.
    prior_source = prior.get("source")
    return (all(key in owner and prior.get(key, owner[key]) == owner[key]
                for key in ("id", "start", "end", "target_body_sha256"))
            and type(prior_source) is dict
            and prior_source.get("body_sha256") == digest)


def repeats_body(owned, packet, row):
    """A failed attempt or an identical rebuild does not claim another range.

    This only affects scans of peer evidence. Registry intervals and counts
    are checked independently, including overlaps with any other owner.
    """
    # Malformed peer evidence never qualifies as a repeat: every record
    # read below is an exact JSON object, so a non-dict row/owner fails
    # closed here instead of crashing the scan that asked.
    if (type(owned) is not dict or not owned or type(packet) is not dict
            or type(row) is not dict
            or packet.get("target_sha256") != NODE115):
        return False
    start, end = row.get("start"), row.get("end")
    if (type(start) is not int or type(end) is not int or "comparison" not in row
            or "id" in row or "source_length" in row):
        return False
    owner = owned.get((start, end))
    if (type(owner) is not dict
            or row.get("target_body_sha256") != owner.get("target_body_sha256")):
        return False
    size, digest = row.get("source_size"), row.get("source_body_sha256")
    if type(size) is not int or size <= 0 or not isinstance(digest, str) or len(digest) != 64:
        return False
    if any(c not in "0123456789abcdef" for c in digest):
        return False
    result = row["comparison"]
    if result is None:
        return size != end - start
    # ``bytes`` is a count: JSON true must not alias a one-byte body.
    if (type(result) is not dict or type(result.get("bytes")) is not int
            or result["bytes"] != size or size != end - start):
        return False
    if result.get("relocation_qualified") is False:
        offsets = result.get("non_relocation_difference_offsets")
        return (type(offsets) is list and bool(offsets)
                and all(type(i) is int and 0 <= i < size for i in offsets))
    return result.get("relocation_qualified") is True and same_source(owner, digest)
