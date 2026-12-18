"""Register four #11355 copies of the rebuilt Info error cleanup on node #115.

Run after RE-001-node115-exact-copy-registration/search.py --search on the same
base. The open-PR snapshots are conservative exclusions: every added hexadecimal
address and every changed file path is excluded, not just registered windows.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-node115-exact-copy-registration"
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
import search  # noqa: E402
from equiv import DEPTH, Image  # noqa: E402
from owners import Owners  # noqa: E402

ORIGIN = "node115-info-error-cleanup-29ef330"
EXPECTED_STARTS = [0x2AB9DB0, 0x2DFD080, 0x5B20920, 0x5BDD8A0]
EXPECTED_ENDS = [0x2AB9F34, 0x2DFD204, 0x5B20AA4, 0x5BDDA24]
EXPECTED_RAW = [366, 366, 360, 360]
PREFIX = "node115-i11355-info-"
SHARD = "research/byte-windows/i11355-info-error-copies.json"
REL = HERE.relative_to(ROOT).as_posix()
RECORDS = HERE / "strict.json"
SCAN = HERE / "scan.json"
EXPECTED_COUNT = 4


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    candidates = json.loads((ROOT / "work/exact-copy-candidates.json").read_text())
    open_addresses = set(json.loads((ROOT / "work/open-pr-addresses.json").read_text()))
    open_prs = json.loads((ROOT / "work/open-pr-files.json").read_text())
    open_files = {f["path"] for pr in open_prs for f in pr["files"]}
    registry = search.load_registry(ROOT)
    aligned = [
        w for w in registry["windows"]
        if w["target"] == "node115"
        and w.get("comparison_mode", "offset-aligned") == "offset-aligned"
    ]

    def credited(r, windows):
        return any(r["start"] < w["end"] and w["start"] < r["end"] for w in windows)

    excluded = Counter()
    eligible = []
    for r in candidates["strict"]:
        if credited(r, aligned):
            excluded["credited_overlap"] += 1
        elif r["start"] in open_addresses:
            excluded["open_pr_address"] += 1
        elif r["source"]["path"] in open_files:
            excluded["open_pr_source_file"] += 1
        elif r["origin_start"] in open_addresses:
            excluded["open_pr_origin_address"] += 1
        else:
            eligible.append(r)

    rows = [r for r in eligible if r["origin"] == ORIGIN]
    assert len(rows) == EXPECTED_COUNT, len(rows)
    assert [r["start"] for r in rows] == EXPECTED_STARTS
    assert [r["end"] for r in rows] == EXPECTED_ENDS
    assert [r["raw_equal_bytes"] for r in rows] == EXPECTED_RAW
    assert all(not r["origin_reused"] for r in rows)
    assert all(r["twin"] == ORIGIN and r["relocation_qualified"] for r in rows)
    assert all("replaces_mismatch" not in r for r in rows)
    assert all(r["origin_start"] not in open_addresses for r in rows)
    assert all(r["source"]["path"] not in open_files for r in rows)

    others = [
        w for w in aligned if w.get("evidence") != f"{REL}/strict.json"
    ]
    taken = sorted((w["start"], w["end"], w["id"]) for w in others)
    starts = [a for a, _, _ in taken]

    def free(r):
        i = bisect_left(starts, r["end"])
        return i == 0 or taken[i - 1][1] <= r["start"]

    assert all(free(r) for r in rows), "selected target interval already has byte credit"
    owner_windows = [
        w for w in others if not w["id"].startswith(tuple(search.PREFIX.values()))
    ]
    owners = Owners(Image(), owner_windows, [r["start"] for r in rows])
    for r in rows:
        r["twin_owner"] = [r["component"], r.get("dependency")]
        r["component"], dependency, r["owner_rule"], r["owner_evidence"] = owners.place(r)
        if dependency:
            r["dependency"] = dependency

    pr_identity = [{"number": p["number"], "head": p["headRefOid"]} for p in open_prs]
    exclusion_evidence = {
        "open_prs": pr_identity,
        "open_pr_addresses": len(open_addresses),
        "open_pr_changed_files": len(open_files),
        "addresses_sha256": sha((ROOT / "work/open-pr-addresses.json").read_bytes()),
        "files_sha256": sha((ROOT / "work/open-pr-files.json").read_bytes()),
    }
    out = {
        "schema_version": 1,
        "work_item": "RE-001",
        "issue": 11355,
        "target_sha256": search.SHA,
        "base_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "group": "strict",
        "depth": DEPTH,
        "selected_origin": ORIGIN,
        "registry_windows_at_search": candidates["registry_windows"],
        "open_pr_exclusions": exclusion_evidence,
        "summary": search.totals(rows),
        "records": rows,
    }
    RECORDS.write_text(json.dumps(out, separators=(",", ":")) + "\n")

    groups = defaultdict(list)
    for r in eligible:
        groups[r["origin"]].append(r)
    unselected = [
        {
            "origin": origin,
            "windows": len(rs),
            "bytes": sum(r["bytes"] for r in rs),
            "starts": [r["start"] for r in rs],
        }
        for origin, rs in sorted(groups.items()) if origin != ORIGIN
    ]
    scan = {
        "schema_version": 1,
        "target_sha256": search.SHA,
        "base_revision": out["base_revision"],
        "registry_windows_at_search": candidates["registry_windows"],
        "strict_candidates": len(candidates["strict"]),
        "strict_candidate_bytes": sum(r["bytes"] for r in candidates["strict"]),
        "differing_candidates_uncredited": len(candidates["differing"]),
        "differing_bytes_uncredited": sum(r["bytes"] for r in candidates["differing"]),
        "rejected_candidates_uncredited": len(candidates["rejected"]),
        "rejected_bytes_uncredited": sum(r["end"] - r["start"] for r in candidates["rejected"]),
        "eligible_strict_after_exclusions": len(eligible),
        "eligible_strict_bytes_after_exclusions": sum(r["bytes"] for r in eligible),
        "excluded_strict": dict(excluded),
        "open_pr_exclusions": exclusion_evidence,
        "selected_origin": ORIGIN,
        "selected_windows": len(rows),
        "unselected_eligible_uncredited": unselected,
        "credit_policy": "Only strict.json's four complete-FDE records receive windows; differing, rejected and unselected candidates receive none.",
    }
    SCAN.write_text(json.dumps(scan, separators=(",", ":")) + "\n")

    rel = f"{REL}/strict.json"
    windows = []
    for i, r in enumerate(rows):
        windows.append({
            "id": f"{PREFIX}{r['start']:x}",
            "label": search.label(r, "strict"),
            "component": r["component"],
            **{k: r[k] for k in ("dependency", "dependency_identity") if k in r},
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": r["source"],
            "source_kind": search.KIND["strict"],
            "boundary_basis": "Complete .eh_frame .text FDE; the original independently rebuilt body compares relocation-qualified",
            "evidence": rel,
            "relocations": {"path": rel, "pointer": ["records", i, "relocations"]},
        })
    (ROOT / SHARD).write_text(
        json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":"), ensure_ascii=False) + "\n"
    )
    raw = json.loads(search.REG.read_text())
    if SHARD not in raw["shards"]:
        raw["shards"].append(SHARD)
    raw["evidence_sha256"][rel] = sha(RECORDS.read_bytes())
    search.REG.write_text(json.dumps(raw, separators=(",", ":"), ensure_ascii=False) + "\n")
    print(json.dumps(out["summary"], indent=2))
    print("scan", json.dumps({k: scan[k] for k in (
        "strict_candidates", "differing_candidates_uncredited", "rejected_candidates_uncredited",
        "eligible_strict_after_exclusions", "excluded_strict")}, sort_keys=True))
    print("open PR exclusions", len(pr_identity), len(open_addresses), len(open_files))
    print("target intervals", ", ".join(f"{r['start']:#x}..{r['end']:#x}" for r in rows))
    print("shard", SHARD)


if __name__ == "__main__":
    main()
