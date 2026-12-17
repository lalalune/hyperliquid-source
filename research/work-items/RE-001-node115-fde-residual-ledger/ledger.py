"""RE-001: classify every node #115 FDE extent against the registered byte-window set.

Reads the pinned node #115 ELF as data (never executes it) and one exact
revision of research/byte-windows.json. Writes summary.json and residual.tsv.
--write regenerates; the default mode recomputes and compares byte for byte.
Neighbour attribution of an uncompared extent is an inference for work
selection only: the nearest exact windows on both sides share one owner.
"""
import argparse, bisect, collections, csv, hashlib, io, json, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE_BUCKETS = [16, 64, 256, 1024, 4096, 16384, 65536, 1 << 62]
BAND = 1 << 20


def load_registry(commit):
    blob = subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:research/byte-windows.json"],
                          check=True, capture_output=True).stdout
    return blob, json.loads(blob)


def owner(w):
    return ("dependency", w["dependency"]) if w.get("dependency") else ("first-party", w["component"])


def classify(data, registry):
    summary, ordered, _gaps = fde_extents(data)
    text = [f for f in ordered if f["section"] == ".text"]
    every = sorted((w for w in registry["windows"] if w["target"] == "node115"),
                   key=lambda w: (w["start"], w["end"], w["id"]))
    unaligned = [w for w in every if w["source"].get("length", w["end"] - w["start"]) != w["end"] - w["start"]]
    unaligned_extents = {(w["start"], w["end"]) for w in unaligned}
    windows = [w for w in every if w not in unaligned]
    exact = collections.defaultdict(list)
    for w in windows:
        exact[(w["start"], w["end"])].append(w)
    merged = []
    for w in windows:
        if merged and w["start"] <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], w["end"])
        else:
            merged.append([w["start"], w["end"]])
    starts = [m[0] for m in merged]

    def covered(lo, hi):
        n, i = 0, max(0, bisect.bisect_right(starts, lo) - 1)
        while i < len(merged) and merged[i][0] < hi:
            n += max(0, min(hi, merged[i][1]) - max(lo, merged[i][0]))
            i += 1
        return n

    window_starts = collections.defaultdict(list)
    for w in windows:
        window_starts[w["start"]].append(w)
    rows, classes = [], collections.Counter()
    class_bytes, owners, owner_bytes = collections.Counter(), collections.Counter(), collections.Counter()
    seen = set()
    for f in text:
        lo, hi = f["start"], f["end"]
        if (lo, hi) in seen:
            classes["duplicate_extent"] += 1
            continue
        seen.add((lo, hi))
        size = hi - lo
        hits = exact.get((lo, hi))
        if not hits and (lo, hi) in unaligned_extents:
            cls = "registered_extent_mismatch_only"
        elif hits:
            kinds = {owner(w) for w in hits}
            cls = "exact_window" if len(kinds) == 1 else "exact_window_conflicting_attribution"
            for k in kinds:
                owners[k] += 1
                owner_bytes[k] += size
        else:
            c = covered(lo, hi)
            if c == 0:
                cls = "uncompared"
            elif c == size:
                cls = "covered_by_other_extents"
            else:
                cls = "partially_covered"
            if cls != "covered_by_other_extents" and window_starts.get(lo):
                cls = "start_only_window"
        classes[cls] += 1
        class_bytes[cls] += size
        if cls == "uncompared":
            rows.append(f)
    exact_by_start = sorted(((lo, hi, owner(ws[0])) for (lo, hi), ws in exact.items()
                             if len({owner(w) for w in ws}) == 1))
    ex_starts = [e[0] for e in exact_by_start]
    sizes, bands, bracket, lsda = collections.Counter(), collections.Counter(), collections.Counter(), 0
    out = []
    for f in rows:
        size = f["end"] - f["start"]
        bucket = next(b for b in SIZE_BUCKETS if size <= b)
        sizes[bucket] += 1
        bands[f["start"] // BAND] += size
        i = bisect.bisect_left(ex_starts, f["start"])
        left = exact_by_start[i - 1][2] if i else None
        right = exact_by_start[i][2] if i < len(exact_by_start) else None
        same = left if left == right and left is not None else None
        bracket[same[0] + ":" + same[1] if same else "mixed-or-edge"] += 1
        lsda += f["lsda"] is not None
        out.append((f, size, same))
    text_fde_bytes = sum(class_bytes.values())
    result = {
        "target": {"path": TARGET, "sha256": SHA256},
        "unwind_summary": {k: summary[k] for k in ("fde_records", "unwind_table_entries", "unique_fde_starts",
                                                   "duplicate_start", "zero_length", "starts_inside_earlier_extent")},
        "text_fde_extents": len(seen),
        "text_fde_extent_bytes": text_fde_bytes,
        "registry_node115_windows": len(every),
        "registry_aligned_windows": len(windows),
        "registry_extent_mismatch_windows": len(unaligned),
        "registry_union_bytes": sum(b - a for a, b in merged),
        "classes": {k: {"extents": classes[k], "bytes": class_bytes[k]} for k in sorted(classes)},
        "exact_window_attribution": {f"{a}:{b}": {"extents": owners[(a, b)], "bytes": owner_bytes[(a, b)]}
                                     for a, b in sorted(owners)},
        "exact_window_first_party_extents": sum(v for (a, _), v in owners.items() if a == "first-party"),
        "exact_window_dependency_extents": sum(v for (a, _), v in owners.items() if a == "dependency"),
        "uncompared": {
            "extents": classes["uncompared"],
            "bytes": class_bytes["uncompared"],
            "with_lsda": lsda,
            "size_buckets_le": {str(b if b < 1 << 62 else "inf"): sizes[b] for b in SIZE_BUCKETS},
            "largest_1mib_bands": [{"band_va": hex(b * BAND), "bytes": n}
                                   for b, n in sorted(bands.items(), key=lambda kv: (-kv[1], kv[0]))[:20]],
            "same_attribution_neighbours_inference": dict(sorted(bracket.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
    }
    tsv = io.StringIO()
    w = csv.writer(tsv, delimiter="\t", lineterminator="\n")
    w.writerow(["start_va", "end_va", "size", "lsda_va", "unwind_index", "same_neighbour_attribution_inference"])
    for f, size, same in out:
        w.writerow([hex(f["start"]), hex(f["end"]), size, "" if f["lsda"] is None else hex(f["lsda"]),
                    f.get("index", ""), f"{same[0]}:{same[1]}" if same else ""])
    return result, tsv.getvalue().encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--registry-commit", help="commit whose byte-windows.json is classified (write mode)")
    a = ap.parse_args()
    data = (ROOT / TARGET).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("node #115 artifact digest mismatch")
    if a.write:
        commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", a.registry_commit or "HEAD"],
                                check=True, capture_output=True, text=True).stdout.strip()
    else:
        commit = json.loads((HERE / "summary.json").read_text())["registry"]["commit"]
    blob, registry = load_registry(commit)
    result, tsv = classify(data, registry)
    result = {"registry": {"path": "research/byte-windows.json", "commit": commit,
                           "sha256": hashlib.sha256(blob).hexdigest()}, **result}
    summary = (json.dumps(result, indent=1) + "\n").encode()
    if a.write:
        (HERE / "summary.json").write_bytes(summary)
        (HERE / "residual.tsv").write_bytes(tsv)
        print("written")
        return
    bad = [n for n, b in (("summary.json", summary), ("residual.tsv", tsv)) if (HERE / n).read_bytes() != b]
    if bad:
        sys.exit("mismatch: " + ", ".join(bad))
    print("ledger.py: OK", result["uncompared"]["extents"], "uncompared extents")


if __name__ == "__main__":
    main()
