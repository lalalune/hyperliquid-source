"""Authenticate the public record snapshot used by blocked #115 comparisons.

The snapshot replaces unavailable private worktree copies. It is a frozen
comparison input set, not a whole-node coverage or ownership denominator.
"""
import fnmatch
import hashlib
import json

def _strict_json_loads(s, **_kw):
    """json.loads that also rejects duplicate keys, NaN/Infinity and overflow."""
    def _pairs(pairs):
        obj = {}
        for _k, _v in pairs:
            if _k in obj:
                raise ValueError("duplicate JSON object key: %r" % (_k,))
            obj[_k] = _v
        return obj
    def _const(name):
        raise ValueError("non-standard JSON constant: %s" % (name,))
    def _float(text):
        _v = float(text)
        if _v != _v or _v in (float("inf"), float("-inf")):
            raise ValueError("JSON number out of range: %s" % (text,))
        return _v
    _kw.setdefault("object_pairs_hook", _pairs)
    _kw.setdefault("parse_constant", _const)
    _kw.setdefault("parse_float", _float)
    try:
        return json.loads(s, **_kw)
    except json.JSONDecodeError:
        raise
    except ValueError as _e:
        _doc = s.decode("utf-8", "replace") if isinstance(s, (bytes, bytearray)) else (s if isinstance(s, str) else "")
        raise json.JSONDecodeError(str(_e), _doc, 0) from _e


def _strict_json_load(fp, **_kw):
    return _strict_json_loads(fp.read(), **_kw)


import os
from pathlib import Path
import re

MANIFEST = "research/work-items/RE-review-open-20261106/prior-source-manifest.json"
MANIFEST_SHA256 = "46cf6bd20d074b66c54a76ebeeea3a8d0b80446ff233b13c1a0aa86d3bcee674"
RECORD_COUNT = 1211
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVE = "research/work-items/RE-review-open-20261106/frozen-prior-inputs"
MARKER = "PRIOR_CORPUS %s %d records verified" % (MANIFEST_SHA256, RECORD_COUNT)
_cache = {}


def verify_files(root, entries):
    root = Path(root).resolve()
    found = []
    seen = set()
    for entry in entries:
        name = entry["path"]
        relative = Path(name)
        if (relative.is_absolute() or ".." in relative.parts
                or not name.startswith("research/work-items/")
                or relative.name != "records.json" or name in seen):
            raise ValueError("invalid or duplicate prior record path: " + name)
        seen.add(name)
        path = root / relative
        try:
            path.resolve().relative_to(root)
            raw = path.read_bytes()
        except (OSError, ValueError) as exc:
            raise ValueError("missing prior record: " + name) from exc
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            # Later reviewed PRs may correct a live packet. Keep this comparison
            # pinned to its original bytes instead of changing its evidence set.
            archived = root / ARCHIVE / relative.parent.name / "records.json"
            try:
                archived.resolve().relative_to(root)
                raw = archived.read_bytes()
            except (OSError, ValueError) as exc:
                raise ValueError("prior record digest mismatch: " + name) from exc
            if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError("archived prior record digest mismatch: " + name)
            path = archived
        found.append(path)
    return tuple(found)


def _reference(root):
    root = Path(os.environ.get("NODE115_PRIOR_ROOT", str(root))).resolve()
    manifest = root / MANIFEST
    try:
        raw = manifest.read_bytes()
    except OSError as exc:
        raise ValueError("missing pinned public prior corpus") from exc
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError("prior corpus manifest digest mismatch")
    record = _strict_json_loads(raw)
    entries = record["records"]
    if (record.get("schema") != 1 or record.get("target_sha256") != TARGET_SHA256
            or len(entries) != RECORD_COUNT):
        raise ValueError("prior corpus scope mismatch")
    try:
        def stamp(path):
            if not path.exists():
                return None
            return hashlib.sha256(path.read_bytes()).hexdigest()
        fingerprint = tuple((entry["path"], stamp(root / entry["path"]),
                             stamp(root / ARCHIVE / Path(entry["path"]).parent.name / "records.json"))
                            for entry in entries)
    except OSError as exc:
        raise ValueError("missing pinned prior record") from exc
    cached = _cache.get(root)
    if cached is None or cached[0] != fingerprint:
        found = verify_files(root, entries)
        _cache[root] = (fingerprint, found)
        print(MARKER)
    return root, _cache[root][1]


def paths(root, pattern="*/records.json"):
    """Return authenticated record paths, or their packet dirs for dir globs."""
    local_root = Path(root).resolve()
    reference_root, found = _reference(root)
    base = reference_root / "research/work-items"
    local_base = local_root / "research/work-items"
    # Extra candidate records can add conflicts, but cannot replace pinned
    # reference inputs or establish a positive is_documented() claim.
    overlays = tuple(local_base.glob("*/records.json")) if local_base.exists() else ()
    if pattern.endswith("records.json"):
        result = {str(p) for p in found
                  if fnmatch.fnmatch(p.parent.name + "/records.json", pattern)}
        result.update(str(p) for p in overlays
                      if fnmatch.fnmatch(p.relative_to(local_base).as_posix(), pattern))
        return sorted(result)
    result = {str(p.parent) for p in found
              if fnmatch.fnmatch(p.parent.name, pattern)}
    result.update(str(p.parent) for p in overlays
                  if fnmatch.fnmatch(p.parent.relative_to(local_base).as_posix(), pattern))
    return sorted(result)


def is_verified(root):
    _reference(root)
    return True


def report_verified(output):
    # The marker attests only as a whole output line: a substring
    # inside a longer line (a negation, a quoted log) is not the
    # verification report, and non-text output cannot carry it.
    if type(output) is not str:
        return False
    return any(line.rstrip("\r") == MARKER
               for line in output.split("\n"))


def _range_bound(value):
    # A bound is an exact integer or its canonical decimal/hex
    # spelling. int() alone truncated floats (2.9 -> 2), read bool
    # as 1, and accepted signed, spaced, underscored and
    # leading-zero spellings, fabricating a range never spelled.
    if type(value) is int:
        return value
    if type(value) is str and re.fullmatch(
            r"0x[0-9a-fA-F]+|0|[1-9][0-9]*", value):
        return int(value, 0)
    raise ValueError("unsupported prior range bound: %r" % (value,))


def parse_range(value):
    if type(value) is list and len(value) == 2:
        lo, hi = (_range_bound(x) for x in value)
    elif type(value) is str:
        match = re.fullmatch(r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)(?:\s*\((\d+) bytes\))?\s*", value)
        if not match:
            raise ValueError("unsupported prior range")
        lo, hi = int(match[1], 16), int(match[2], 16)
        if match[3] is not None and match[3] != str(hi - lo):
            raise ValueError("prior range byte annotation mismatch")
    else:
        raise ValueError("unsupported prior range")
    if lo < 0 or hi <= lo:
        raise ValueError("invalid prior range bounds")
    return lo, hi


def _explicit_ranges(record, inside=False):
    if isinstance(record, dict):
        if inside:
            if "range" in record:
                try:
                    yield parse_range(record["range"])
                except ValueError:
                    pass
            elif "start" in record and "end" in record:
                try:
                    yield parse_range([record["start"], record["end"]])
                except ValueError:
                    pass
        for key, child in record.items():
            if key.startswith(("next", "prev", "cited")) or key in ("survey", "census"):
                continue
            yield from _explicit_ranges(child, inside or key in ("exhibits", "windows"))
    elif isinstance(record, list):
        for child in record:
            yield from _explicit_ranges(child, inside)


def is_documented(root, lo, hi):
    """A former next-work hint can now have a complete, pinned exhibit."""
    # Exact, ordered bounds only: bool/float bounds aliased the
    # exhibit edges, and an inverted query inside an exhibit
    # reported an empty range as documented.
    if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi:
        raise ValueError("invalid documented-range bounds")
    _, found = _reference(root)
    for path in found:
        record = _strict_json_loads(path.read_bytes())
        if any(a <= lo and hi <= b for a, b in _explicit_ranges(record)):
            return True
    return False


def _exact_json_equal(expected, actual):
    # Identity is exact: a dict/str subclass can lie through __eq__
    # (reflected comparison runs first for subclasses), and bool
    # aliases int 1, so neither may spell the pinned record.
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return (len(actual) == len(expected)
                and all(type(key) is str for key in actual)
                and all(key in actual
                        and _exact_json_equal(value, actual[key])
                        for key, value in expected.items()))
    if type(expected) is list:
        return (len(actual) == len(expected)
                and all(_exact_json_equal(item, other)
                        for item, other in zip(expected, actual)))
    return expected == actual


def is_reference_packet(root, slug, record):
    """A committed copy of the exact pinned packet is not a slug collision."""
    if type(slug) is not str:
        return False
    _, found = _reference(root)
    matching = [p for p in found if p.parent.name == slug]
    return (len(matching) == 1
            and _exact_json_equal(_strict_json_loads(matching[0].read_bytes()), record))
