"""Idempotently register census packet windows in research/byte-windows.json.

Usage: python3 tools/register_census_delta.py research/work-items/<packet> [...]

The packet must provide census.py with build_delta(records, bodies_sha, census_sha)
and WINDOW_PREFIX, plus census.json and bodies.bin. Existing rows carrying the
packet prefix are replaced; any overlap with another node115 window is refused.
Gates are never changed. Refresh generated files with `make catalogue` afterwards.
"""
import bisect
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def register(packet):
    name = "census_" + packet.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, packet / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    census_bytes = (packet / "census.json").read_bytes()
    doc = json.loads(census_bytes)
    delta = mod.build_delta(doc["records"], sha((packet / "bodies.bin").read_bytes()), sha(census_bytes))
    path = ROOT / "research" / "byte-windows.json"
    registry = json.loads(path.read_text())
    prefix = mod.WINDOW_PREFIX
    kept = [w for w in registry["windows"] if not w["id"].startswith(prefix)]
    # Prefix rows may have been moved into shards by shard_byte_windows.py;
    # they are replaced too, or re-registering a packet would leave the
    # sharded copies behind as duplicate ids overlapping the new rows.
    shard_docs = []
    shard_rows = []
    for shard in registry.get("shards", []):
        doc = json.loads((ROOT / shard).read_text())
        rows = [w for w in doc["windows"] if not w["id"].startswith(prefix)]
        shard_docs.append((shard, doc, rows))
        shard_rows.extend(rows)
    spans = sorted((w["start"], w["end"], w["id"]) for w in kept + shard_rows
                   if w["target"] == "node115")
    starts = [s for s, _, _ in spans]
    added = []
    for w in delta["windows"]:
        # An empty or inverted window overlaps nothing in the checks
        # below, so it would be registered as-is -- and then every
        # later byte_window_overlaps run reports the whole registry
        # as malformed. Refuse it here, at the writer, with the same
        # exact-integer range rule the reader applies.
        if (type(w["start"]) is not int or type(w["end"]) is not int
                or w["end"] <= w["start"]):
            raise SystemExit("%s has malformed range [%r, %r)"
                             % (w["id"], w["start"], w["end"]))
        i = bisect.bisect_right(starts, w["start"])
        for s, e, other in spans[max(0, i - 1):i + 1]:
            if s < w["end"] and w["start"] < e:
                raise SystemExit("%s overlaps registered window %s" % (w["id"], other))
        added.append({k: v for k, v in w.items() if v is not None})
    # The neighbour check above only compares against already-registered
    # spans, so windows inside the delta itself could overlap each other
    # (or repeat an id) and be registered as-is.
    seen_ids = {w["id"] for w in kept + shard_rows}
    widest = None
    for w in sorted(added, key=lambda row: row["start"]):
        if w["id"] in seen_ids:
            raise SystemExit("duplicate window id %s" % w["id"])
        seen_ids.add(w["id"])
        if widest is not None and w["start"] < widest["end"]:
            raise SystemExit("%s overlaps delta window %s" % (w["id"], widest["id"]))
        if widest is None or w["end"] > widest["end"]:
            widest = w
    for shard, doc, rows in shard_docs:
        if len(rows) != len(doc["windows"]):
            doc["windows"] = rows
            (ROOT / shard).write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    registry["windows"] = kept + added
    registry["evidence_sha256"].update(delta["evidence_sha256"])
    path.write_text(json.dumps(registry, separators=(",", ":")) + "\n")
    print("registered %d windows from %s" % (len(added), packet.relative_to(ROOT).as_posix()))


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for arg in sys.argv[1:]:
        register((ROOT / arg).resolve())


if __name__ == "__main__":
    main()
