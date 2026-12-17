"""Register the seven selected #11355 copies of one rebuilt node #115 FDE.

Run after RE-001-node115-exact-copy-registration/search.py --search on the same
base revision. The selection is deliberately limited to one original rebuild.
Every active aligned registry window, including prior copy packets, is an
overlap control. Re-running excludes only this packet's own previous shard.
"""
from bisect import bisect_left
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-001-node115-exact-copy-registration"
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
import search  # noqa: E402
from equiv import DEPTH, Image  # noqa: E402
from owners import Owners  # noqa: E402

ORIGIN = "node115-fp-abci-history-entry-cleanup-2dff370"
EXPECTED_STARTS = [
    0x2CA1810,
    0x487A0C0,
    0x4C34730,
    0x4DFA670,
    0x51C6AE0,
    0x563C9D0,
    0x5A52920,
]
PREFIX = "node115-i11355-hist-"
SHARD = "research/byte-windows/i11355-history-entry-copies.json"
REL = HERE.relative_to(ROOT).as_posix()
RECORDS = HERE / "strict.json"
EXPECTED_COUNT = 7


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    candidates = json.loads((ROOT / "work/exact-copy-candidates.json").read_text())
    rows = [r for r in candidates["strict"] if r["origin"] == ORIGIN]
    assert len(rows) == EXPECTED_COUNT, len(rows)
    assert [r["start"] for r in rows] == EXPECTED_STARTS
    assert all(not r["origin_reused"] for r in rows)
    assert all(r["twin"] == ORIGIN and r["relocation_qualified"] for r in rows)
    assert all("replaces_mismatch" not in r for r in rows)

    registry = search.load_registry(ROOT)
    others = [
        w for w in registry["windows"]
        if w["target"] == "node115" and w.get("evidence") != f"{REL}/strict.json"
        and w.get("comparison_mode", "offset-aligned") == "offset-aligned"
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

    out = {
        "schema_version": 1,
        "work_item": "RE-001",
        "issue": 11355,
        "target_sha256": search.SHA,
        "group": "strict",
        "depth": DEPTH,
        "selected_origin": ORIGIN,
        "registry_windows_at_search": candidates["registry_windows"],
        "summary": search.totals(rows),
        "records": rows,
    }
    RECORDS.write_text(json.dumps(out, separators=(",", ":")) + "\n")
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
    print("target intervals", ", ".join(f"{r['start']:#x}..{r['end']:#x}" for r in rows))
    print("shard", SHARD)


if __name__ == "__main__":
    main()
