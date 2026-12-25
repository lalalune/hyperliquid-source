"""Check the complete code registry for concurrent owners, without editing it."""
from pathlib import Path
import json
import sys

from proposal import HERE, SUBJECTS, rows
sys.path.insert(0, "tools")
from byte_progress import loads_evidence
from census_evidence import owned_repeat_extents, repeats_owned_window

ROOT = Path.cwd()
PREFIXES = ("node115-fp-abci-low-root-",)


def registry_neighbors():
    # Stream one shard at a time. Retain every overlapping owner and any ID repeats.
    main = loads_evidence((ROOT/"research/byte-windows.json").read_bytes())
    ids = {w["id"] for w in json.loads((HERE/"previous.json").read_bytes())}
    overlaps = []
    names = main["shards"]
    if len(set(names)) != len(names):
        raise ValueError("duplicate shard")
    for key in [None]+names:
        if key is None:
            part = main
        else:
            path = (ROOT/key).resolve()
            if not path.is_relative_to(ROOT):
                raise ValueError("external shard")
            part = loads_evidence(path.read_bytes())
            if part.get("shards"):
                raise ValueError("nested shard")
        for row in part["windows"]:
            if row.get("target") != "node115":
                continue
            if row["id"] in ids or any(row["start"] < a+n and a < row["end"] for a, n in SUBJECTS.items()):
                if key != "research/byte-windows/fp-abci.json":
                    raise ValueError("changed shard")
                overlaps.append(row)
    return overlaps


def check_overlay(current, changes):
    if len(current) != len(changes) or len(changes) != 3:
        raise ValueError("duplicate registration")
    for row in changes:
        prior = row["prior_candidate"]
        owner, = [q for q in current if row["id"] == q["id"]]
        if owner not in (row, prior) or "dependency" in row or row["component"] != "abci":
            raise ValueError("changed prior")
        for key in ("id", "start", "end", "component", "target", "target_body_sha256"):
            if row[key] != prior[key]:
                raise ValueError("changed "+key)
    for p in PREFIXES:
        records = {"windows": changes}
        ext = owned_repeat_extents(ROOT, records, p)
        if len(ext) != 3:
            raise ValueError("census count")
        for row in changes:
            if row["id"].startswith(p) and not repeats_owned_window(ext, row, row["start"], row["end"]):
                raise ValueError("lost census identity")


if __name__ == "__main__":
    active = registry_neighbors()
    proposed = rows()["windows"]
    check_overlay(active, proposed)
    count = 0
    for row in proposed:
        old = row["prior_candidate"]
        for k, value in (("start", old["start"]+1), ("end", old["end"]-1), ("component", "storage"),
                         ("dependency", "rust-core"), ("target_body_sha256", "0"*64), ("id", "other")):
            bad = [dict(w, **{k: value}) if w is row else w for w in proposed]
            try:
                check_overlay(active, bad)
            except ValueError:
                count += 1
            else:
                raise ValueError("accepted "+k)
    print("PASS all #115 code shards and inline records. Three exclusive first-party ABCI owners")
    print("PASS three two-level prior chains, zero new code/data intervals and", count, "controls")
