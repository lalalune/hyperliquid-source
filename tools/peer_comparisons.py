"""Recognize a second experiment on an existing #115 census body."""

import hashlib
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
    return result.get("relocation_qualified") is True and digest == owner["source"]["body_sha256"]


def repeats_owned_evidence(packet, row, owner):
    """An archived registry row, linkage of the same object, or target-only trace."""
    if not owner:
        return False
    if isinstance(packet, list):
        return row == owner
    if packet.get('target_sha256') == NODE115 and row.get('id') == owner['id']:
        source = row.get('unlinked_sha256', row.get('compiler_sha256', row.get('source_sha256')))
        target = row.get('target_body_sha256', row.get('target_sha256', row.get('sha256')))
        return source == owner['source']['body_sha256'] and target == owner['target_body_sha256']
    if (packet.get('targetSha256') != NODE115 or 'instructions' not in row
            or row.get('sha256') != owner['target_body_sha256']
            or set(row) - {'start', 'end', 'fde', 'fileOffset', 'size', 'sha256', 'bytes',
                           'instructions', 'instructionCount', 'ripReferences', 'gnuBytePartitionEqual'}):
        return False
    try:
        code = b''.join(bytes.fromhex(i['bytes']) for i in row['instructions'])
    except (KeyError, TypeError, ValueError):
        return False
    return len(code) == owner['end'] - owner['start'] and hashlib.sha256(code).hexdigest() == row['sha256']
