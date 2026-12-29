"""Shard-aware read/replace helpers for the #3925 vaults placement packets.

research/byte-windows.json is an index that lists shard files (see tools/shard_byte_windows.py).
load() returns the materialized registry; replace_windows() rewrites windows in whichever
shard (or inline list) holds them and pins new evidence digests in the index.

Every document the write paths touch (the index, each shard, the
replacement windows and the evidence pins) is read through one
validated reader before anything is written, mirroring the invariants
byte_progress.load_registry enforces on the read path: a duplicated
key, a non-JSON number or a mistyped field must fail closed here
instead of being silently dropped and then rewritten over the only
copy, and a malformed evidence map must not surface after earlier
shards have already been rewritten.
"""
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = "research/byte-windows.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import os
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

_SHA256 = re.compile(r"[0-9a-f]{64}")


def load(path=None):
    path = Path(path) if path else ROOT / INDEX
    if not path.is_absolute():
        path = ROOT / path
    try:
        relative = path.relative_to(ROOT)
    except ValueError:
        raise ValueError(f"registry index outside the repository: {path}") from None
    return bp.load_registry(ROOT, str(relative))


def _dump(obj):
    return json.dumps(obj, separators=(",", ":"), allow_nan=False) + "\n"


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key!r}")
        result[key] = value
    return result


def _loads(raw, label):
    """Strict JSON: duplicate keys and non-JSON numbers are refused.

    Plain ``json.loads`` keeps only the last value of a duplicated
    ``"windows"`` key and accepts ``NaN``/``Infinity``/overflowing
    ``1e999``; on a write path either would be rewritten over the
    registry file, silently losing records or pinning invalid JSON.
    """
    def reject_constant(name):
        raise ValueError(f"non-JSON number: {name}")

    def finite_float(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError(f"non-finite number: {text}")
        return value

    try:
        return json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_unique_object,
                          parse_constant=reject_constant,
                          parse_float=finite_float)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid {label}: {exc}") from None


def _check_json_value(value, label):
    """A replacement record must round-trip as the JSON it claims to be.

    ``json.dumps`` would otherwise write ``NaN`` as invalid JSON,
    spell integer dict keys as strings and tuples as arrays, changing
    the record on its way into the registry.
    """
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{label}: non-finite number {value!r}")
        return
    if type(value) is list:
        for item in value:
            _check_json_value(item, label)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(f"{label}: non-string key {key!r}")
            _check_json_value(item, label)
        return
    raise ValueError(f"{label}: not a JSON value: {value!r}")


def _validate_windows(windows, label):
    if type(windows) is not list:
        raise ValueError(f"{label}: windows must be a list")
    for window in windows:
        if type(window) is not dict:
            raise ValueError(f"{label}: window record must be an object: {window!r}")
        wid = window.get("id")
        if type(wid) is not str or not wid or wid != wid.strip():
            raise ValueError(f"{label}: window id must be a non-empty string: {wid!r}")
    return windows


def _validate_records(records, label):
    if type(records) is not list or any(type(r) is not dict for r in records):
        raise ValueError(f"{label}: must be a list of objects")
    return records


def _validate_evidence(evidence, label):
    if type(evidence) is not dict:
        raise ValueError(f"{label}: evidence_sha256 must be an object")
    for path, digest in evidence.items():
        if type(path) is not str or not path:
            raise ValueError(f"{label}: evidence path must be a non-empty string: {path!r}")
        if type(digest) is not str or not _SHA256.fullmatch(digest):
            raise ValueError(f"{label}: evidence digest for {path!r} is not a sha256: {digest!r}")
    return evidence


def _contained(relative, label):
    """Resolve a registry-relative path, refusing escapes from the repo.

    load_registry refuses shard paths outside the root; the write
    paths resolved them bare, so a ``../`` shard entry would have
    been rewritten wherever it pointed.
    """
    if type(relative) is not str or not relative or Path(relative).is_absolute():
        raise ValueError(f"{label}: path must be repository-relative: {relative!r}")
    candidate = (ROOT / relative).resolve()
    if candidate == ROOT or not candidate.is_relative_to(ROOT):
        raise ValueError(f"{label}: path escapes the repository: {relative!r}")
    return candidate


def read_index(path):
    """Read and validate the registry index document at ``path``."""
    label = f"registry index {path}"
    idx = _loads(Path(path).read_bytes(), label)
    if type(idx) is not dict:
        raise ValueError(f"{label}: top level must be an object")
    if type(idx.get("schema_version")) is not int or idx["schema_version"] != 1:
        raise ValueError(f"{label}: unknown schema_version {idx.get('schema_version')!r}")
    shards = idx.get("shards", [])
    if type(shards) is not list:
        raise ValueError(f"{label}: shards must be a list")
    seen = set()
    for shard in shards:
        resolved = _contained(shard, label)
        # A respelled (``research/../research/x``), symlinked or
        # hardlinked repeat names the same shard file as an earlier
        # entry: the exact-string duplicate check this replaces let
        # it through, so load() materialized its windows twice and
        # an upserted fresh row read back as a duplicate id.
        # Identity is the resolved path plus, when the file exists,
        # its (device, inode) -- the only identity a hardlink
        # shares with the shard it repeats.
        identities = {("path", str(resolved))}
        try:
            stat = resolved.stat()
        except OSError:
            pass
        else:
            identities.add(("inode", stat.st_dev, stat.st_ino))
        if seen & identities:
            raise ValueError(f"{label}: duplicate shard in registry")
        seen |= identities
    _validate_windows(idx.get("windows", []), label)
    _validate_records(idx.get("data_windows", []), label)
    if "evidence_sha256" in idx:
        _validate_evidence(idx["evidence_sha256"], label)
    if "targets" in idx and type(idx["targets"]) is not dict:
        raise ValueError(f"{label}: targets must be an object")
    return idx


def read_shard(relative):
    """Read and validate one shard document named by the index."""
    label = f"registry shard {relative}"
    data = _loads(_contained(relative, label).read_bytes(), label)
    if type(data) is not dict:
        raise ValueError(f"{label}: top level must be an object")
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError(f"{label}: unknown schema_version {data.get('schema_version')!r}")
    if "windows" not in data:
        raise ValueError(f"{label}: missing windows list")
    _validate_windows(data["windows"], label)
    _validate_records(data.get("data_windows", []), label)
    return data


def _by_id(new_windows):
    """Index replacement windows by id, refusing duplicate input ids.

    A dict comprehension would silently keep only the last record for a
    repeated id, and upsert would append both copies of a fresh id,
    leaving duplicate ids that load_coverage rejects. Refuse instead,
    before anything is written. Mistyped records are refused the same
    way rather than dying on a bare subscript or being written as
    JSON that does not round-trip.
    """
    if isinstance(new_windows, (str, bytes, dict)):
        raise ValueError("new windows must be a list of window records")
    todo = {}
    for w in new_windows:
        if type(w) is not dict:
            raise ValueError(f"window record must be an object: {w!r}")
        wid = w.get("id")
        if type(wid) is not str or not wid or wid != wid.strip():
            raise ValueError(f"window id must be a non-empty string: {wid!r}")
        _check_json_value(w, f"window {wid!r}")
        if wid in todo:
            raise ValueError(f"duplicate window id in input: {wid}")
        todo[wid] = w
    return todo


def _evidence_arg(evidence):
    if evidence is None:
        return None
    return dict(_validate_evidence(evidence, "evidence pins"))


def replace_windows(new_windows, evidence=None, index=None):
    index_path = Path(index) if index else ROOT / INDEX
    # Validate the inputs and every document before writing any of
    # them, so an unknown id or a malformed evidence map cannot leave
    # earlier shards rewritten with the index (and its evidence pins)
    # still describing the old set.
    todo = _by_id(new_windows)
    evidence = _evidence_arg(evidence)
    idx = read_index(index_path)
    shards = []
    found = set()
    for shard in idx.get("shards", []):
        data = read_shard(shard)
        shards.append((_contained(shard, "registry shard"), data))
        found.update(w["id"] for w in data["windows"] if w["id"] in todo)
    found.update(w["id"] for w in idx.get("windows", []) if w["id"] in todo)
    missing = sorted(set(todo) - found)
    if missing:
        raise KeyError(f"windows not in registry: {missing}")
    for sp, data in shards:
        hit = False
        for i, w in enumerate(data["windows"]):
            if w["id"] in todo:
                # Replace every copy: an id present both inline and in a
                # shard must not keep a stale second record.
                data["windows"][i] = todo[w["id"]]
                hit = True
        if hit:
            _atomic_write_text(sp, _dump(data), encoding="utf-8")
    for i, w in enumerate(idx.get("windows", [])):
        if w["id"] in todo:
            idx["windows"][i] = todo[w["id"]]
    if evidence:
        idx.setdefault("evidence_sha256", {}).update(evidence)
    _atomic_write_text(index_path, _dump(idx), encoding="utf-8")


def upsert_windows(new_windows, shard="research/byte-windows/fp-vaults.json", evidence=None, index=None):
    """Replace windows that already exist anywhere; append the rest to shard (idempotent)."""
    new_windows = list(_by_id(new_windows).values())
    evidence = _evidence_arg(evidence)
    index_path = Path(index) if index else ROOT / INDEX
    # The whole index is validated up front: load() alone would
    # accept a duplicated key or a NaN field that the write below
    # would then rewrite over the registry.
    idx = read_index(index_path)
    present = {w["id"] for w in load(index)["windows"]}
    old = [w for w in new_windows if w["id"] in present]
    fresh = [w for w in new_windows if w["id"] not in present]
    if fresh:
        # Fresh windows appended to a shard the index does not list are
        # invisible to load(), so a rerun would append them again. Refuse
        # before replacing anything, and confirm the shard itself is a
        # valid registry shard (a mistyped windows field would
        # otherwise surface only after the old windows were replaced).
        # Identity is the resolved file, as in read_index: a respelled
        # (``research/../research/...``) or symlinked spelling of a listed
        # shard is that shard, not an unlisted one.
        listed = {str(_contained(s, "registry shard"))
                  for s in idx.get("shards", [])}
        if str(_contained(shard, "upsert shard")) not in listed:
            raise ValueError(f"fresh windows would go to unlisted shard: {shard}")
        read_shard(shard)
    if old:
        replace_windows(old, evidence, index)
    if fresh:
        sp = _contained(shard, "upsert shard")
        data = read_shard(shard)
        data["windows"].extend(fresh)
        _atomic_write_text(sp, _dump(data), encoding="utf-8")
    if evidence and not old:
        idx = read_index(index_path)
        idx.setdefault("evidence_sha256", {}).update(evidence)
        _atomic_write_text(index_path, _dump(idx), encoding="utf-8")
    return len(old), len(fresh)


def overlaps(index=None):
    """Pairs of overlapping node115 windows in the materialized registry (index + shards)."""
    ws = []
    for w in load(index)["windows"]:
        if type(w) is not dict:
            raise ValueError(f"window record must be an object: {w!r}")
        if w.get("target") != "node115":
            continue
        if type(w.get("id")) is not str or not w["id"]:
            raise ValueError(f"window id must be a non-empty string: {w.get('id')!r}")
        start, end = w.get("start"), w.get("end")
        # An empty or inverted window overlaps nothing, so the sweep
        # below reported it as overlapping whatever wide window
        # contains its start. A malformed range is an error, never
        # an overlap pair (mirrors tools/byte_window_overlaps.py).
        if type(start) is not int or type(end) is not int or end <= start:
            raise ValueError(
                f"window {w.get('id')!r} has malformed range [{start!r}, {end!r})")
        ws.append((start, end, w["id"]))
    ws.sort()
    # Report every overlapping pair, not only pairs against the
    # furthest-reaching window so far: with nested windows
    # wide [0,100), mid [10,90), inner [20,30) a reach-only sweep
    # reports wide/mid and wide/inner but drops mid/inner, so the
    # --overlaps count under-reports the conflicts to resolve.
    # Keep every still-open window (end past the current start);
    # sorted starts make that exactly the windows overlapping w.
    out, active = [], []
    for w in ws:
        active = [a for a in active if a[1] > w[0]]
        out.extend((a, w) for a in active)
        active.append(w)
    return out


def main(argv):
    if argv != ["--overlaps"]:
        # A mistyped flag must not read as a clean overlap report:
        # previously any other argument (or none) exited 0 silently.
        print("usage: vaults_registry_i3925.py --overlaps", file=sys.stderr)
        return 2
    pairs = overlaps()
    for a, b in pairs:
        print(a[2], hex(a[0]), hex(a[1]), "overlaps", b[2], hex(b[0]), hex(b[1]))
    print("node115 window overlaps:", len(pairs))
    return 1 if pairs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
