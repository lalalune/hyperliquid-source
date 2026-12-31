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


PROJECTION = HERE / "registry-projection.tsv"
PROJECTION_FORMAT = "node115-window-projection v1: start_delta_hex end_minus_start_hex owner_index source_length"


def _git_show(commit, path):
    return subprocess.run(["git", "-C", str(ROOT), "show", commit + ":" + path],
                          check=True, capture_output=True).stdout


def load_registry(commit):
    """Registry at one commit, with shards materialized in listed order.

    The returned digest bytes are the top-level blob when it lists no shards
    (the pre-sharding form), otherwise the top-level blob followed by one
    "path sha256" line per shard, so the recorded SHA-256 pins every shard."""
    blob = _git_show(commit, "research/byte-windows.json")
    registry = json.loads(blob)
    shards = registry.get("shards") or []
    if not shards:
        return blob, registry
    windows, lines = list(registry.get("windows", [])), []
    for path in shards:
        shard = _git_show(commit, path)
        windows.extend(json.loads(shard)["windows"])
        lines.append(path + " " + hashlib.sha256(shard).hexdigest() + "\n")
    registry = dict(registry)
    registry["windows"] = windows
    return blob + "".join(lines).encode(), registry


def commit_available(commit):
    return subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{commit}:research/byte-windows.json"],
                          capture_output=True).returncode == 0


def _rows(registry):
    return sorted((w["start"], w["end"], *owner(w), w["source"].get("length", -1))
                  for w in registry["windows"] if w["target"] == "node115")


def project(registry):
    """The node #115 window fields classify() reads (extent, owner, source.length) as compact TSV bytes.

    Window ids are dropped: classify() uses them only as a sort tie-break and its
    outputs depend on extents, owners and source lengths alone."""
    rows = _rows(registry)
    owners = sorted({(k, n) for _, _, k, n, _ in rows})
    index = {o: i for i, o in enumerate(owners)}
    out = [PROJECTION_FORMAT, "owners\t" + "\t".join(f"{k}:{n}" for k, n in owners)]
    prev = 0
    for start, end, kind, name, length in rows:
        out.append(f"{start - prev:x}\t{end - start:x}\t{index[(kind, name)]}\t{'' if length < 0 else length}")
        prev = start
    return ("\n".join(out) + "\n").encode()


def load_projection(raw=None):
    """Rebuild a registry-shaped dict from the committed projection (no git history needed)."""
    lines = (raw if raw is not None else PROJECTION.read_bytes()).decode().splitlines()
    if lines[0] != PROJECTION_FORMAT or not lines[1].startswith("owners\t"):
        raise ValueError("projection header mismatch")
    owners = [o.split(":", 1) for o in lines[1].split("\t")[1:]]
    windows, prev = [], 0
    for n, line in enumerate(lines[2:]):
        delta, size, oi, length = line.split("\t")
        start = prev + int(delta, 16)
        prev = start
        kind, name = owners[int(oi)]
        w = {"id": f"projection-{n}", "target": "node115", "start": start,
             "end": start + int(size, 16), "source": {}}
        w["dependency" if kind == "dependency" else "component"] = name
        if length:
            w["source"]["length"] = int(length)
        windows.append(w)
    return {"windows": windows}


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
        blob, registry = load_registry(commit)
        blob_sha = hashlib.sha256(blob).hexdigest()
        PROJECTION.write_bytes(project(registry))
    else:
        pinned = json.loads((HERE / "summary.json").read_text())["registry"]
        commit, blob_sha = pinned["commit"], pinned["sha256"]
        if commit_available(commit):
            blob, full = load_registry(commit)
            if hashlib.sha256(blob).hexdigest() != blob_sha or project(full) != PROJECTION.read_bytes():
                sys.exit("projection does not match the pinned registry revision")
            print("projection: matches", commit[:12], "byte-windows.json sha256", blob_sha[:12])
        else:
            print("projection: pinned commit not in this clone; using committed projection")
        registry = load_projection()
    result, tsv = classify(data, registry)
    result = {"registry": {"path": "research/byte-windows.json", "commit": commit,
                           "sha256": blob_sha}, **result}
    summary = (json.dumps(result, indent=1, sort_keys=True) + "\n").encode()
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
