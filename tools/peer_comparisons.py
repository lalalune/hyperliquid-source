"""Recognize a second experiment on an existing #115 census body.

The RE-006 overlap accounting and the owned registry rows are read through
one validated reader: a duplicated JSON key, a non-JSON number, a mistyped
``registered_exact`` (a bare string made the membership test a substring
match), a repeated packet/row, an address spelling ``int(..., 16)`` would
have tolerated (signs, underscores, whitespace), or a count that disagrees
with the rows it summarises is refused whole, instead of silently deciding
which peer rows count as corroborated. Two owned windows on one interval
are likewise refused instead of the later row overwriting the owner.
"""

import json
import math
import re
import sys
from pathlib import Path
def _startswith_strict(value, prefix, *args):
    """startswith() that refuses an empty computed prefix.

    value.startswith(prefix) with a computed prefix that happens to
    be "" (or b"", an empty tuple, or a tuple containing "") matches
    every value: "anything".startswith("") is True, so a prefix that
    silently collapsed to empty -- a missing field, a stripped
    marker, an empty config entry -- turns this check into an
    unconditional pass instead of failing where the prefix was
    produced. Reject an empty prefix; a non-empty prefix (including
    a tuple of non-empty prefixes and the optional start/end slice
    arguments) delegates unchanged to value.startswith.
    """
    prefixes = prefix if isinstance(prefix, tuple) else (prefix,)
    if not prefixes or any(isinstance(p, (str, bytes)) and not p
                           for p in prefixes):
        raise ValueError(
            "startswith prefix is empty; refusing an unconditional "
            "match for %r" % (value,))
    return value.startswith(prefix, *args)



_TOOLS = str(Path(__file__).resolve().parent)
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)
import byte_progress

NODE115 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OVERLAP = "research/work-items/RE-006-node115-btree-registry-overlap/overlap.json"

_ADDRESS = re.compile(r"0x[0-9a-fA-F]+")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_PACKET_COUNTS = (
    "windows", "bytes", "already_registered_windows",
    "already_registered_bytes",
    "already_registered_source_sha_equal_target_windows",
    "net_new_windows", "net_new_bytes",
)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in peer-comparison input")
        result[key] = value
    return result


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number in peer-comparison input")
    return value


def _loads(raw):
    """Strict JSON: duplicate keys and non-JSON numbers are refused."""
    # Exact buffer types only: a bytes/bytearray subclass can
    # override __bytes__ and substitute a different accounting
    # document than the buffer it was constructed with.
    if isinstance(raw, (bytes, bytearray)) and type(raw) not in (bytes, bytearray):
        raise ValueError("peer-comparison input must be exact bytes/bytearray")
    if type(raw) in (bytes, bytearray):
        raw = bytes(raw).decode("utf-8")
    return json.loads(
        raw,
        object_pairs_hook=_unique_object,
        parse_constant=lambda name: (_ for _ in ()).throw(
            ValueError("non-JSON number in peer-comparison input")),
        parse_float=_finite_float,
    )


def _is_digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _address(value, what):
    if type(value) is not str or _ADDRESS.fullmatch(value) is None:
        raise ValueError("%s is not a 0x address" % what)
    return int(value, 16)


def _count(value, what):
    if type(value) is not int or value < 0:
        raise ValueError("%s is not a non-negative count" % what)
    return value


def _names(value, what):
    if (type(value) is not list
            or any(type(name) is not str or not name for name in value)
            or len(set(value)) != len(value)):
        raise ValueError("%s is not a list of distinct names" % what)
    return value


def _exact_keys(value, what):
    # Exact text keys only, as _loads produces: a str-subclass key
    # can spell equality/hash for the field lookups below while
    # not being the JSON key it answers as.
    if any(type(key) is not str for key in value):
        raise ValueError("%s keys are not exact strings" % what)


def validate_overlap(data):
    """The RE-006 overlap contract every committed accounting satisfies.

    Returns [(work_item, start, end, registered_exact), ...] in file order.
    """
    # Exact JSON shapes only, as _loads produces and _names/_count
    # already require: a dict/list/str subclass can override
    # get/__getitem__/__iter__ to answer differently across the
    # repeated registry/packets/rows/count reads below, so the
    # validated rows need not be the accounting presented.
    if type(data) is not dict:
        raise ValueError("overlap accounting is not a JSON object")
    _exact_keys(data, "overlap accounting")
    # Corroboration is decided by the row listings alone, so an accounting
    # may leave out the registry name, its window count and the row sizes.
    # Whichever of them is present must still be right.
    if "registry" in data and (type(data["registry"]) is not str
                               or not data["registry"]):
        raise ValueError("overlap accounting names no registry")
    if "registry_node115_windows" in data:
        _count(data["registry_node115_windows"],
               "overlap registry_node115_windows")
    packets = data.get("packets")
    if type(packets) is not list:
        raise ValueError("overlap accounting \"packets\" is not a list")
    rows = []
    seen_items, seen_rows = set(), set()
    for packet in packets:
        if type(packet) is not dict:
            raise ValueError("overlap packet is not an object")
        _exact_keys(packet, "overlap packet")
        work_item = packet.get("work_item")
        if type(work_item) is not str or not work_item:
            raise ValueError("overlap packet has no work_item")
        if work_item in seen_items:
            raise ValueError("duplicate overlap packet: %s" % work_item)
        seen_items.add(work_item)
        packet_rows = packet.get("rows")
        if type(packet_rows) is not list:
            raise ValueError("overlap packet %s \"rows\" is not a list" % work_item)
        for field in _PACKET_COUNTS:
            if field in packet:
                _count(packet[field], "overlap packet %s %s" % (work_item, field))
        net_new = packet.get("net_new")
        if net_new is not None and (type(net_new) is not list
                or any(type(entry) is not str for entry in net_new)):
            raise ValueError(
                "overlap packet %s \"net_new\" is not a list of ranges" % work_item)
        for entry in net_new or []:
            bounds = entry.split("..")
            if len(bounds) != 2:
                raise ValueError(
                    "overlap packet %s net_new range is malformed"
                    % work_item)
            start = _address(bounds[0], "overlap net_new start")
            end = _address(bounds[1], "overlap net_new end")
            if end <= start:
                raise ValueError(
                    "overlap packet %s net_new range is empty"
                    % work_item)
        total_bytes = registered = registered_bytes = 0
        for row in packet_rows:
            if type(row) is not dict:
                raise ValueError(
                    "overlap packet %s row is not an object" % work_item)
            _exact_keys(row, "overlap packet %s row" % work_item)
            start = _address(row.get("start"),
                             "overlap packet %s row start" % work_item)
            end = _address(row.get("end"),
                           "overlap packet %s row end" % work_item)
            if end <= start:
                raise ValueError(
                    "overlap packet %s row extent is empty" % work_item)
            size = end - start
            if "size" in row and (type(row["size"]) is not int
                                  or row["size"] != size):
                raise ValueError(
                    "overlap packet %s row size disagrees with its extent"
                    % work_item)
            exact = _names(row.get("registered_exact"),
                           "overlap packet %s registered_exact" % work_item)
            _names(row.get("registered_overlapping_other_extent", []),
                   "overlap packet %s registered_overlapping_other_extent"
                   % work_item)
            for field in ("packet_raw_equal", "registered_raw_equal"):
                if field in row and type(row[field]) is not bool:
                    raise ValueError(
                        "overlap packet %s %s is not a boolean"
                        % (work_item, field))
            key = (work_item, start, end)
            if key in seen_rows:
                raise ValueError("duplicate overlap row")
            seen_rows.add(key)
            total_bytes += size
            if exact:
                registered += 1
                registered_bytes += size
            rows.append((work_item, start, end, exact))
        # A recorded summary that disagrees with its own rows would move
        # the corroboration counts without any row changing.
        expected = {
            "windows": len(packet_rows),
            "bytes": total_bytes,
            "already_registered_windows": registered,
            "already_registered_bytes": registered_bytes,
            "net_new_windows": len(packet_rows) - registered,
            "net_new_bytes": total_bytes - registered_bytes,
        }
        for field, value in expected.items():
            if field in packet and packet[field] != value:
                raise ValueError(
                    "overlap packet %s %s disagrees with its rows"
                    % (work_item, field))
        if net_new is not None and len(net_new) != expected["net_new_windows"]:
            raise ValueError(
                "overlap packet %s lists %d net_new ranges for %d "
                "unregistered rows"
                % (work_item, len(net_new), expected["net_new_windows"]))
        sha_equal = packet.get(
            "already_registered_source_sha_equal_target_windows")
        if sha_equal is not None and sha_equal > registered:
            raise ValueError(
                "overlap packet %s source-sha-equal count exceeds its "
                "registered rows" % work_item)
    return rows


def owned_bodies(root, prefix, registry=None):
    if not isinstance(prefix, str) or not prefix:
        raise ValueError("owned-body prefix is not a non-empty string")
    if registry is None:
        root = Path(root)
        path = root / "research/byte-windows.json"
        if not path.is_file():
            return {}
        registry = byte_progress.load_registry(root, "research/byte-windows.json")
    if not isinstance(registry, dict) or not isinstance(registry.get("windows"), list):
        raise ValueError("byte registry \"windows\" is not a list of records")
    owned = {}
    for window in registry["windows"]:
        if not isinstance(window, dict):
            raise ValueError("byte registry window record is not an object")
        window_id, target = window.get("id"), window.get("target")
        if not isinstance(window_id, str) or not window_id \
                or not isinstance(target, str) or not target:
            raise ValueError(
                "byte registry window record has no id/target")
        if target != "node115" or not _startswith_strict(window_id, prefix) \
                or window.get("comparison_mode") == "extent-mismatch":
            continue
        start, end = window.get("start"), window.get("end")
        if type(start) is not int or type(end) is not int \
                or start < 0 or end <= start:
            raise ValueError(
                "owned window %s has a malformed extent" % window_id)
        if (start, end) in owned:
            raise ValueError(
                "two owned windows share interval [%#x, %#x): %s and %s"
                % (start, end, owned[(start, end)]["id"], window_id))
        owned[(start, end)] = window
    return owned


def corroborated_rows(root, owned):
    """Peer rows that the RE-006 overlap accounting lists as one owned window.

    RE-006-node115-btree-registry-overlap names, for each BTreeMap byte-match
    row, the registered windows with the identical extent; those packets keep
    their own records unchanged. A listing counts only while the named window
    is still owned with that extent. Keys are (work item, start, end).
    """
    root = Path(root).resolve()
    path = root / OVERLAP
    if not owned or not path.is_file():
        return {}
    if not path.resolve().is_relative_to(root):
        raise ValueError("overlap accounting resolves outside the repository")
    accepted = {}
    for work_item, start, end, exact in validate_overlap(_loads(path.read_bytes())):
        owner = owned.get((start, end))
        if owner and owner["id"] in exact:
            accepted[(work_item, start, end)] = owner
    return accepted


def same_source(owner, digest):
    """A linked placement can supersede the very same unlinked body."""
    if not isinstance(owner, dict) or not _is_digest(digest):
        return False
    source = owner.get("source")
    if isinstance(source, dict) and digest == source.get("body_sha256"):
        return True
    prior = owner.get("prior_candidate")
    if not isinstance(prior, dict):
        return False
    # Some records store only the fields changed during linking. Explicit
    # identity fields must still describe the registered target interval.
    prior_source = prior.get("source")
    return (all(prior.get(key, owner.get(key)) == owner.get(key)
                for key in ("id", "start", "end", "target_body_sha256"))
            and isinstance(prior_source, dict)
            and prior_source.get("body_sha256") == digest)


def repeats_body(owned, packet, row):
    """A failed attempt or an identical rebuild does not claim another range.

    This only affects scans of peer evidence. Registry intervals and counts
    are checked independently, including overlaps with any other owner.
    """
    if not owned or not isinstance(packet, dict) \
            or packet.get("target_sha256") != NODE115 \
            or not isinstance(row, dict):
        return False
    start, end = row.get("start"), row.get("end")
    if (type(start) is not int or type(end) is not int or start < 0 or end <= start
            or "comparison" not in row
            or "id" in row or "source_length" in row):
        return False
    owner = owned.get((start, end))
    if not isinstance(owner, dict) \
            or row.get("target_body_sha256") != owner.get("target_body_sha256"):
        return False
    size, digest = row.get("source_size"), row.get("source_body_sha256")
    if type(size) is not int or size <= 0 or not _is_digest(digest):
        return False
    result = row["comparison"]
    if result is None:
        return size != end - start
    if not isinstance(result, dict) or type(result.get("bytes")) is not int \
            or result.get("bytes") != size or size != end - start:
        return False
    if result.get("relocation_qualified") is False:
        offsets = result.get("non_relocation_difference_offsets")
        return (isinstance(offsets, list) and bool(offsets)
                and len(set(offsets)) == len(offsets)
                and all(type(i) is int and 0 <= i < size for i in offsets))
    return result.get("relocation_qualified") is True and same_source(owner, digest)
