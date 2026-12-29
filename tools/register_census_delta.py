"""Idempotently register census packet windows in research/byte-windows.json.

Usage: python3 tools/register_census_delta.py research/work-items/<packet> [...]

The packet must provide census.py with build_delta(records, bodies_sha, census_sha)
and WINDOW_PREFIX, plus census.json and bodies.bin. Existing rows carrying the
packet prefix are replaced, unless a row has another id than the delta rows and
its evidence or source lies in another packet directory. Prefix rows of another packet
that shares the prefix are kept: RE-011-evm-state-rmp-275dbc0 and
RE-011-evm-state-rmp-3197450 both use node115-evm-state-rmp-, and registering
the second deleted the first one's windows. Any overlap with another node115 window is refused.
Gates are never changed. Refresh generated files with `make catalogue` afterwards.

This is a writer of the byte-windows registry, so it reads the index, every
shard, the census document and the packet delta through the same contract the
registry reader and tools/byte_windows_io.py enforce, and validates all of it
before writing anything: no repeated JSON keys (a shadowed "windows" list
would be dropped by the rewrite), contained unique shard paths (a shard path
leaving the repository would be read and rewritten there), no nested shard
lists, well-formed window rows with unique ids outside the replaced prefix,
and evidence digests that map contained paths to SHA-256 values. A malformed
registry or delta is refused whole instead of being partially rewritten.
"""
import bisect
import hashlib
import importlib.util
import json
import re
import sys
import unicodedata
from pathlib import Path

from byte_windows_io import _load_registry_file, _shard_paths, _unique_object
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

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "research/byte-windows.json"
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _fail(message):
    raise SystemExit(message)


def _evidence(value, what):
    """Return a validated {contained path: sha256} evidence mapping."""
    # Exact shapes only: the delta comes from packet code, and a dict/list/str
    # subclass can spell the validated mapping/rows/ids through get()/items()
    # while the rewrite below reads different stored data. Plain shapes only.
    if type(value) is not dict:
        _fail("%s evidence_sha256 must map paths to digests" % what)
    seen = {}
    for path, digest in value.items():
        parts = path.split("/") if type(path) is str else []
        # Canonical segments only, as census_evidence._canonical_path
        # enforces for this registry: a segment Windows strips
        # trailing dots/spaces from, or an ADS/drive colon, spells
        # the same file as the unstripped path while pinning a
        # second digest for it.
        if (not parts or path.startswith("/") or "\\" in path
                or ":" in path
                or any(part in ("", ".", "..") or part != part.strip()
                       or part != part.rstrip(".") for part in parts)
                or any(ord(char) < 32 or ord(char) == 127
                       for char in path)):
            _fail("%s evidence path is not repository-relative: %r"
                  % (what, path))
        # Case-folded and NFC/NFD spellings are one file on a
        # case-/normalization-insensitive host (census_evidence
        # _path_key): two pins naming it would pin two digests.
        folded = unicodedata.normalize("NFC", path.casefold())
        if folded in seen:
            _fail("%s evidence path %r duplicates %r under "
                  "case/NFC folding" % (what, path, seen[folded]))
        seen[folded] = path
        if type(digest) is not str or not DIGEST.match(digest):
            _fail("%s evidence digest for %s is not a SHA-256" % (what, path))
    return value


def _rows(rows, what):
    """Validate window rows the overlap/replacement logic relies on."""
    for row in rows:
        if type(row) is not dict \
                or type(row.get("id")) is not str or not row["id"] \
                or type(row.get("target")) is not str or not row["target"] \
                or type(row.get("start")) is not int \
                or type(row.get("end")) is not int \
                or not 0 <= row["start"] < row["end"]:
            _fail("%s window record is malformed: %r" % (what, row))
    return rows


def _data_rows(registry, what, prefix):
    # data_windows are not replaced by a census registration; a prefix row
    # hiding there would survive as a duplicate of the new code window.
    rows = registry.get("data_windows", [])
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("id"), str) \
                and row["id"].startswith(prefix):
            _fail("%s data window %s carries the census prefix but is "
                  "not replaced by registration" % (what, row["id"]))
    return rows


def register(packet):
    name = "census_" + packet.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, packet / "census.py")
    if spec is None or spec.loader is None:
        _fail("census packet has no readable census.py: %s" % packet)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    prefix = mod.WINDOW_PREFIX
    # Every id starts with the empty string, so an empty (or non-string)
    # prefix would treat the whole registry -- inline and sharded -- as
    # this packet's old rows and replace all of it with the delta.
    if type(prefix) is not str or not prefix:
        _fail("census WINDOW_PREFIX must be a non-empty string")
    census_bytes = (packet / "census.json").read_bytes()
    try:
        census = json.loads(census_bytes, object_pairs_hook=_unique_object)
    except ValueError as error:
        _fail("census.json is not valid JSON: %s" % error)
    if type(census) is not dict \
            or type(census.get("records")) is not list:
        _fail("census.json must be an object with a \"records\" list")
    delta = mod.build_delta(census["records"],
                            sha((packet / "bodies.bin").read_bytes()),
                            sha(census_bytes))
    if type(delta) is not dict \
            or type(delta.get("windows")) is not list:
        _fail("census delta must be an object with a \"windows\" list")
    delta_evidence = _evidence(delta.get("evidence_sha256"), "census delta")
    added = []
    for row in _rows(delta["windows"], "census delta"):
        # A delta row outside the prefix could never be replaced by
        # re-registering the packet, so it would duplicate on the next run.
        if not row["id"].startswith(prefix):
            _fail("census delta window %s does not carry prefix %s"
                  % (row["id"], prefix))
        added.append({k: v for k, v in row.items() if v is not None})
    delta_ids = {row["id"] for row in added}
    packet_dir = "research/work-items/%s/" % packet.resolve().name

    def replaced(row):
        if not row["id"].startswith(prefix):
            return False
        if row["id"] in delta_ids:
            return True
        source = row.get("source")
        paths = [row.get("evidence"),
                 source.get("path") if isinstance(source, dict) else None]
        return not any(isinstance(x, str)
                       and x.startswith("research/work-items/")
                       and not x.startswith(packet_dir) for x in paths)

    root = ROOT.resolve()
    try:
        path, registry, inline = _load_registry_file(
            root, REGISTRY, "byte registry index", windows_required=False,
            allow_shards=True)
        shard_rels = _shard_paths(registry)
    except (ValueError, OSError) as error:
        _fail(str(error))
    _evidence(registry.get("evidence_sha256", {}), "byte registry index")
    # The merge below updates by exact spelling, so a delta pin
    # respelled (case/NFC) against a registry pin would keep both
    # digests for one file; validate the merged map too.
    _evidence({**registry.get("evidence_sha256", {}), **delta_evidence},
              "merged evidence pins")
    _data_rows(registry, "byte registry index", prefix)
    kept = [w for w in _rows(inline, "byte registry index")
            if not replaced(w)]
    # Prefix rows may have been moved into shards by shard_byte_windows.py;
    # they are replaced too, or re-registering a packet would leave the
    # sharded copies behind as duplicate ids overlapping the new rows.
    shard_docs = []
    shard_rows = []
    seen_paths = {path}
    for shard in shard_rels:
        try:
            shard_path, doc, rows = _load_registry_file(
                root, shard, "byte registry shard %s" % shard,
                windows_required=True)
        except (ValueError, OSError) as error:
            _fail(str(error))
        if shard_path in seen_paths:
            _fail("byte registry shard resolves to another registry "
                  "file: %s" % shard)
        seen_paths.add(shard_path)
        if doc.get("shards"):
            # The reader expands only the index's shard list; rows in a
            # nested list would be invisible to replacement and overlap.
            _fail("byte registry shard %s lists nested shards" % shard)
        _data_rows(doc, "byte registry shard %s" % shard, prefix)
        rows = [w for w in _rows(rows, "byte registry shard %s" % shard)
                if not replaced(w)]
        shard_docs.append((shard_path, doc, rows))
        shard_rows.extend(rows)

    # Ids outside the replaced prefix must already be unique: a repeated
    # id hides one window behind the other, and registering would rewrite
    # the registry with the duplication intact.
    seen_ids = set()
    for row in kept + shard_rows:
        if row["id"] in seen_ids:
            _fail("duplicate window id %s" % row["id"])
        seen_ids.add(row["id"])

    spans = sorted((w["start"], w["end"], w["id"]) for w in kept + shard_rows
                   if w["target"] == "node115")
    starts = [s for s, _, _ in spans]
    # Widest end among spans starting at or before each point: comparing
    # only the immediate neighbours misses a delta window inside a wide
    # registered span that a narrower later span shadows in start order.
    widest_end = []
    widest_id = []
    for start, end, other in spans:
        if widest_end and widest_end[-1] >= end:
            widest_end.append(widest_end[-1])
            widest_id.append(widest_id[-1])
        else:
            widest_end.append(end)
            widest_id.append(other)
    for w in added:
        if w["target"] != "node115":
            continue
        i = bisect.bisect_right(starts, w["start"]) - 1
        if i >= 0 and w["start"] < widest_end[i]:
            _fail("%s overlaps registered window %s" % (w["id"], widest_id[i]))
        if i + 1 < len(spans) and spans[i + 1][0] < w["end"]:
            _fail("%s overlaps registered window %s"
                  % (w["id"], spans[i + 1][2]))
    # The neighbour check above only compares against already-registered
    # spans, so windows inside the delta itself could overlap each other
    # (or repeat an id) and be registered as-is.
    widest = None
    for w in sorted(added, key=lambda row: row["start"]):
        if w["id"] in seen_ids:
            _fail("duplicate window id %s" % w["id"])
        seen_ids.add(w["id"])
        if w["target"] != "node115":
            continue
        if widest is not None and w["start"] < widest["end"]:
            _fail("%s overlaps delta window %s" % (w["id"], widest["id"]))
        if widest is None or w["end"] > widest["end"]:
            widest = w

    # Serialize every payload before writing any file, as
    # byte_windows_io.replace_windows does: a delta value JSON cannot
    # spell (a set, bytes, ...) or a non-finite float -- which the
    # default encoder writes as the invalid JSON tokens NaN/Infinity
    # that byte_progress.load_registry refuses -- must refuse the whole
    # registration, not leave earlier shards rewritten while the index
    # still describes the old registry.
    registry["windows"] = kept + added
    registry.setdefault("evidence_sha256", {}).update(delta_evidence)
    payloads = []
    try:
        for shard_path, doc, rows in shard_docs:
            if len(rows) != len(doc["windows"]):
                doc["windows"] = rows
                payloads.append((shard_path, json.dumps(
                    doc, separators=(",", ":"), allow_nan=False) + "\n"))
        payloads.append((path, json.dumps(
            registry, separators=(",", ":"), allow_nan=False) + "\n"))
    except (TypeError, ValueError) as error:
        _fail("census delta is not JSON-serializable registry data: %s"
              % error)
    for target, payload in payloads:
        _atomic_write_text(target, payload)
    # The packet may be given by an absolute path outside the repository;
    # registration has already succeeded by here, so reporting it must not
    # fail (and block any following packets) on the display path.
    try:
        shown = packet.relative_to(ROOT).as_posix()
    except ValueError:
        shown = str(packet)
    print("registered %d windows from %s" % (len(added), shown))


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for arg in sys.argv[1:]:
        register((ROOT / arg).resolve())


if __name__ == "__main__":
    main()
