"""Recognize a second experiment on an existing #115 census body."""

import json

NODE115 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def owned_bodies(root, prefix, registry=None):
    if registry is None:
        path = root / "research/byte-windows.json"
        if not path.is_file():
            return {}
        registry = json.loads(path.read_bytes())
    if type(prefix) is not str:
        raise ValueError("owned-body prefix must be a string")
    owned = {}
    for w in registry["windows"]:
        if not isinstance(w, dict) or w.get("target") != "node115":
            continue
        if type(w.get("id")) is not str or not w["id"].startswith(prefix):
            continue
        if w.get("comparison_mode") == "extent-mismatch":
            continue
        start, end = w.get("start"), w.get("end")
        if type(start) is not int or type(end) is not int:
            raise ValueError(f"owned window {w['id']}: start/end must be exact ints")
        # Two matching windows on one interval are ambiguous ownership:
        # the old dict comprehension silently kept whichever came last
        # and dropped the other owner from every later comparison.
        if (start, end) in owned:
            raise ValueError(
                f"duplicate owned window interval {(start, end)}: "
                f"{owned[(start, end)]['id']} and {w['id']}")
        owned[(start, end)] = w
    return owned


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
