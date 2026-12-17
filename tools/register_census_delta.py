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
    shard_rows = []
    for shard in registry.get("shards", []):
        shard_rows.extend(json.loads((ROOT / shard).read_text())["windows"])
    spans = sorted((w["start"], w["end"], w["id"]) for w in kept + shard_rows
                   if w["target"] == "node115" and not w["id"].startswith(prefix))
    starts = [s for s, _, _ in spans]
    added = []
    for w in delta["windows"]:
        i = bisect.bisect_right(starts, w["start"])
        for s, e, other in spans[max(0, i - 1):i + 1]:
            if s < w["end"] and w["start"] < e:
                raise SystemExit("%s overlaps registered window %s" % (w["id"], other))
        added.append({k: v for k, v in w.items() if v is not None})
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
