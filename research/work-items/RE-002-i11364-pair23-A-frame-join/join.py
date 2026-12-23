"""Join #11364 object results at the exact #115 FDE boundaries, from the repository root."""
import argparse
import csv
import hashlib
import json
import mmap
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
BULK = PACKETS / "RE-002-node115-unwind-comparison"
sys.path.insert(0, str(BULK))
import compare

u = compare.unwind
check = u.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CATALOGUE = Path("research/catalogue/byte-coverage.json")
V = PACKETS / "RE-002-i11364-build-variants"
STAKING = PACKETS / "RE-002-i11364-staking-unwind-115"
ACTION = PACKETS / "RE-010-node115-action-dispatch-unwind-ledger"
BOUNDS = PACKETS / "RE-002-i11364-fde-object-boundaries"
OLD = PACKETS / "RE-002-i11364-uncompared-records"
PRIOR = [
    "RE-001-i11364-w11n13-abci-list-unwind/results.json",
    "RE-001-i11364-w11n21-orderbook-family/results.json",
    "RE-001-i11364-w12n13-watch-unwind/results.json",
    "RE-001-i11364-w12n21-order-decoders/measurements.json",
    "RE-001-i11364-w13n13-split-unwind/results.json",
    "RE-001-i11364-w13n21-slab-level-serde/results.json",
    "RE-008-i11364-active-stake-unwind/records.json",
    "RE-002-node115-pc-field-writers/unwind.json",
]
inputs = {}


def fingerprint(path):
    with path.open("rb") as f:
        value = hashlib.file_digest(f, "sha256").hexdigest()
    inputs[str(path)] = value
    return value


def tsv(path):
    fingerprint(path)
    with path.open() as f:
        yield from csv.DictReader(f, delimiter="\t")


def document(path):
    fingerprint(path)
    return json.loads(path.read_bytes())


def windows():
    # Read the compact generated catalogue one record at a time. Fail on format drift.
    marker, decoder = '"windows":[', json.JSONDecoder()
    with CATALOGUE.open() as f:
        buf = f.read(1 << 20)
        check(marker in buf, "catalogue format")
        pos = buf.index(marker) + len(marker)
        while True:
            if len(buf) - pos < (1 << 17):
                buf, pos = buf[pos:] + f.read(1 << 20), 0
            item, pos = decoder.raw_decode(buf, pos)
            check(item["target"] == "node115", "non-115 catalogue row")
            yield item
            if buf[pos] == "]":
                break
            check(buf[pos] == ",", "catalogue delimiter")
            pos += 1


def va(value):
    return int(value, 16) if isinstance(value, str) else value


def read_frame(obj):
    frame = dict(obj)
    for field in ("cfa", "cie", "lsda"):
        if frame[field] is not None:
            frame[field] = bytes.fromhex(frame[field])
    for field in ("types", "sites"):
        if frame.get(field) is not None:
            frame[field] = tuple(frame[field]) if field == "types" else list(map(tuple, frame[field]))
    return frame


def confirm(frame, result, ident):
    check((compare.digest(frame) == ident) == (result == "equal"), "record digest")
    if result == "padding":
        tail = frame["cfa"]
        shorter = u.trimmed(tail)
        other = shorter if tail != shorter else tail + bytes(4)
        check(compare.digest(dict(frame, cfa=other)) == ident, "padding direction")


def read_ledgers(target):
    found, flags, seen = defaultdict(list), defaultdict(set), Counter()
    origins = {}

    def add(start, end, source, result, ident=None):
        frame = target.frame(start)
        check(start + frame["range"] == end, f"wrong extent {start:x}")
        if ident is not None:
            confirm(frame, result, ident)
        found[start].append((source, result))
        seen[source] += 1

    for name, path in (("bulk", BULK), ("variants", V), ("staking", STAKING)):
        for r in tsv(path / "results.tsv"):
            if name == "staking" and r["source"] != "this-packet":
                continue
            start = va(r["start"])
            if name == "staking":
                check(compare.digest(target.frame(start)) == r["node_record"], "staking node")
                end, ident = va(r["end"]), r["compiled_record"]
            else:
                end, ident = target.fdes[start]["end"], r["record"]
                if int(r["seen"]) > 1:
                    flags[start].add(name + "-several-records")
                if int(r["literal"]) < compare.WEAK:
                    flags[start].add(name + "-weak")
            add(start, end, name, r["result"], ident)
    for r in tsv(BULK / "open.tsv"):
        for start in map(va, r["starts"].split()):
            check(start not in origins, "duplicate original reason")
            origins[start] = r["reason"]
    for r in tsv(BULK / "prior.tsv"):
        if r["result_here"] == "-":
            flags[va(r["start"])].add("prior-pointer")
    objects = {va(r["start"]): r for r in tsv(ACTION / "objects.tsv")}
    for r in tsv(ACTION / "ledger.tsv"):
        if r["status"] == "open":
            continue
        start, end = va(r["start"]), va(r["end"])
        obj = objects.get(start)
        if obj:
            confirm(target.frame(start), obj["result"], obj["record"])
        if obj and obj["result"] != r["status"]:
            flags[start].add("dispatch-alternative")
        if target.fdes.get(start, {}).get("end") != end:
            flags[start].add("dispatch-extent")
            continue
        add(start, end, "dispatch", r["status"])
    # Full normalized records from field writers and component supplements.
    for path in PRIOR:
        doc = document(PACKETS / path)
        if isinstance(doc, dict):
            check(doc["target_sha256"] == SHA, "prior target")
            doc = doc.get("records", doc.get("windows"))
        for row in doc:
            start = va(row.get("start", row.get("target_va")))
            for obj in row.get("candidates", [row]):
                built = read_frame(obj["compiled"])
                node = read_frame(obj["target"])
                check(not u.differences(target.frame(start), node), f"prior {path} {start:x}")
                result = u.cause(built, node)
                check(result == obj.get("result", obj.get("verdict", obj.get("status"))), "prior result")
                add(start, va(row.get("end", start + node["range"])), path.split("/")[0], result)
    for path in ("RE-001-i11364-evm-rpc-harness-unwind", "RE-001-i11364-evm-rpc-batch4-unwind"):
        doc = document(PACKETS / path / "measurements.json")
        check(doc["target_sha256"] == SHA, "RPC target")
        for batch in doc.get("packets", {"batch": doc.get("functions")}).values():
            for row in batch:
                start, end = va(row["start"]), va(row["end"])
                f = target.fdes[start]
                check((f["fde"], f["cie"]) == (va(row["fde_va"]), va(row["cie_va"])), "RPC FDE")
                check(row["cie"]["normalized_equal"], "RPC CIE")
                result = "equal" if row["fde"]["normalized_equal"] else "padding"
                if result == "padding":
                    check(row["fde_padding"]["equal"], "RPC padding")
                lsda = row["lsda"]
                if lsda:
                    at = target._offset(".gcc_except_table", f["lsda"])
                    blob = target.data[at:at + lsda["size"]]
                    check(hashlib.sha256(blob).hexdigest() == lsda["target_sha256"] and
                          (lsda["target_sha256"] == lsda["rebuilt_sha256"]) == lsda["raw_equal"], "RPC LSDA")
                    if not lsda["raw_equal"]:
                        result = "lsda-difference"
                else:
                    check(f["lsda"] is None, "missing LSDA")
                add(start, end, path, result)
    for r in tsv(PACKETS / "RE-001-node115-i11364-b/candidates.tsv"):
        start = va(r["start"])
        frame = target.frame(start)
        check((frame["fde"], frame["lsda_va"]) == (va(r["fde_va"]), va(r["lsda_va"])), "vote FDE")
        check(compare.record_bytes(target, start) == (int(r["fde_bytes"]), int(r["decoded_bytes"])), "vote size")
        add(start, start + int(r["code_bytes"]), "vote", r["result"])
    for r in document(PACKETS / "RE-002-i11364-callsite-windows/records.json")["windows"]:
        start = va(r["start"])
        check([list(s) for s in target.frame(start)["sites"]] == r["node_sites"], "call site")
        check(target.frame(start)["range"] == r["size"], "callsite extent")
        if r["status"] != "open":
            flags[start].add("reported-settled")
        else:
            flags[start].add("open-condition")
    serial = PACKETS / "RE-005-node115-serialization-unwind-records"
    frames = document(serial / "records.json")
    for row in tsv(serial / "results.tsv"):
        start = va(row["start"])
        frame = read_frame(frames.pop(row["start"]))
        result = u.cause(frame, target.frame(start))
        check(result == row["result"] and frame["range"] == int(row["bytes"]), "codec comparison")
        add(start, start + int(row["bytes"]), "serialization", result)
    check(not frames, "unjoined codec frame")
    for row in tsv(PACKETS / "RE-004-node115-fees-unwind/results.tsv"):
        if row["result"] in ("equal", "padding"):
            start = va(row["start"])
            add(start, start + int(row["bytes"]), "fees", row["result"])
    # The older container and wave files keep the complete object section,
    # including alignment beyond the end of an LSDA. Decode that endpoint.
    for group in ("bincode-fork-container-unwind-records", "serialization-unwind-wave1",
                  "serialization-unwind-wave2", "serialization-unwind-wave3"):
        doc = document(PACKETS / ("RE-005-node115-" + group) / "records.json")
        for row in doc.get("rows", doc["windows"]):
            start = va(row["start"])
            lsda = None
            if row["lsda"] is not None:
                blob = bytes.fromhex(row["lsda"])
                try:
                    lsda = u.parse_lsda(blob, 0, len(blob), lambda at, value: value or None)
                except ValueError as exc:
                    if str(exc) != "Truncated or oversized ULEB128":
                        raise
                    flags[start].add("truncated-lsda")
                    print(f"Excluded short object LSDA: {group} {start:#x} {len(blob)} bytes")
                    continue
                check(not any(lsda["types"]), "unresolved type slot")
            frame = u.record(None, row["fde_range"],
                             (b"\x04" + bytes(4) if lsda else b"\0") + bytes.fromhex(row["program"]),
                             bytes.fromhex(row["cie"]), "rust_eh_personality" if lsda else None, lsda)
            result = u.cause(frame, target.frame(start))
            add(start, start + row["size"], group, result)
    settled = (PACKETS / "RE-002-i11364-callsite-windows/offline.log")
    fingerprint(settled)
    for line in settled.read_text().splitlines():
        if line.endswith(": callee may unwind -> equal; callee inferred nounwind -> call-site-ranges"):
            start = va(line.split(":")[0])
            check("reported-settled" in flags[start], "settled site")
            add(start, start + target.frame(start)["range"], "callsite-log", "equal")
    return found, flags, seen, origins


def selection(start, end, spans):
    overlap = [w for w in spans if w[0] < end and start < w[1]]
    exact = [w for w in overlap if w[:2] == (start, end)]
    if exact:
        return "qualified" if exact[0][2] else "not-qualified", exact[0]
    return ("partial" if overlap else "no-window"), None


def controls(frame):
    check(selection(1, 4, [(1, 4, True)])[0] == "qualified", "baseline")
    check(selection(1, 4, [(1, 3, True)])[0] == "partial", "short")
    check(selection(1, 4, [(1, 4, False)])[0] == "not-qualified", "negative")
    check(selection(1, 4, [(0, 1, True), (4, 8, True)])[0] == "no-window", "abut")
    for name, variant in (("range", dict(frame, range=frame["range"] - 1)),
                          ("CIE", dict(frame, cie=frame["cie"] + b"\0")),
                          ("CFA", dict(frame, cfa=frame["cfa"] + b"\0"))):
        try:
            confirm(variant, "equal", compare.digest(frame))
        except ValueError:
            continue
        raise ValueError(name + " control accepted")


def join(target, out, builds):
    initial = fingerprint(CATALOGUE)
    spans = []
    for w in windows():
        s, e = w["start"], w["end"]
        check(s < e and hashlib.sha256(target.body(s, e - s)).hexdigest() == w["target_body_sha256"],
              f"catalogue target code {s:x}")
        spans.append((s, e, w["relocation_qualified"], w["raw_equal"], w.get("dependency") or w["component"]))
    spans.sort()
    check(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "catalogue overlap")
    check(initial == fingerprint(CATALOGUE), "changing catalogue")
    other_windows = Counter()
    with (out / "ineligible-windows.tsv").open("w") as fp:
        fp.write("start\tend\towner\tqualified\tfde_end_at_start\treason\n")
        for start, end, qualified, _, owner in spans:
            fde_end = target.fdes.get(start, {}).get("end")
            if fde_end == end and qualified:
                continue
            reason = "not-qualified" if fde_end == end else "no-fde-start" if not fde_end else "extent"
            other_windows[reason] += 1
            original = f"{fde_end:x}" if fde_end is not None else "-"
            fp.write(f"{start:x}\t{end:x}\t{owner}\t{int(qualified)}\t{original}\t{reason}\n")
    print("Catalogue", initial, len(spans), flush=True)
    found, flags, sources, origins = read_ledgers(target)
    previous = {va(r["start"]): r["why"] for r in tsv(OLD / "uncompared.tsv")}
    boundaries = {va(r["start"]): r for r in tsv(BOUNDS / "boundaries.tsv")}
    print("Ledger starts", len(found), flush=True)
    controls(target.frame(min(found)))
    cies, j = sorted(target.cies), 0
    counts, shifted, missing, marked, omitted = defaultdict(Counter), Counter(), Counter(), Counter(), Counter()
    changed, alerts = Counter(), Counter()
    summary = {"node_sha256": SHA, "inputs": inputs, "windows": len(spans), "sources": sources,
               "groups": counts, "uncompared_transitions": shifted, "missing_by_bulk": missing,
               "marked_by_result": marked, "marked_owner_changes": changed, "flags": alerts,
               "outside_current_eligible_set": omitted}
    if builds:
        import emitted
        wanted = defaultdict(dict)
        for start, end, qualified, _, _ in spans:
            if not qualified or target.fdes.get(start, {}).get("end") != end:
                continue
            entries = found.get(start, ())
            results = {r for _, r in entries}
            if "equal" not in results or start in boundaries:
                wanted[end - start][start] = next((x for x in ("equal", "padding") if x in results),
                                                  "different" if entries else "missing")
        emitted.collect(builds, wanted, target, out)
        fresh = defaultdict(set)
        with (out / "emitted.jsonl").open() as fp:
            for row in map(json.loads, fp):
                start, result = row["start"], row["result"]
                confirm(target.frame(start), result, row["compiled_record"])
                fresh[start].add((row["build"], result))
        for start in sorted(fresh):
            flags[start].add("object-recheck" if start in found else "fresh")
            for build, result in sorted(fresh[start]):
                found[start].append((build, result))
                sources[build] += 1
    writers = {}
    for name in ("uncompared", "missing", "residual", "ambiguous", "boundaries", "excluded"):
        dest = (out / (name + ".tsv")).open("w")
        dest.write("start\tend\tfde_bytes\tlsda_bytes\tcie\towner\tresult\tbulk_open\tobservations\tflags\n")
        writers[name] = dest
    canonical = hashlib.sha256()
    for start in sorted(target.fdes):
        frame = target.frame(start)
        end, tail = start + frame["range"], frame["cfa"]
        while j < len(spans) and spans[j][1] <= start:
            j += 1
        kind, window = selection(start, end, spans[j:j + 1])
        old = previous.get(start, "qualified")
        if old != kind:
            shifted[f"{old}->{kind}"] += 1
        n, m = compare.record_bytes(target, start)
        cie = cies.index(frame["cie_va"])
        owner = window[4] if window else "-"
        entries = found.get(start, ())
        results = {r for _, r in entries}
        verdict = next((x for x in ("equal", "padding") if x in results), "different" if entries else "missing")
        eligible = kind == "qualified"
        status = verdict if eligible else kind
        hints = flags.get(start, set())
        if len(results) > 1:
            hints.add("different-results")
        if eligible:
            alerts.update(hints)
        families = ["all", "qualified" if eligible else "uncompared", status]
        if eligible:
            families.append("catalogue-raw-equal" if window[3] else "catalogue-normalized")
        for group in families:
            counts[group].update(functions=1, code=end - start, fde=n, tables=int(bool(m)), lsda=m)
        emit = []
        if not eligible:
            emit.append("uncompared")
            if entries:
                omitted[verdict] += 1
                emit.append("excluded")
        elif verdict == "missing":
            missing[origins.get(start, "later")] += 1
            emit.append("missing")
        elif verdict != "equal":
            emit.append("residual")
        if entries and hints:
            emit.append("ambiguous")
        if u.trimmed(tail) != tail:
            b = boundaries.pop(start)
            check(va(b["end"]) == end and va(b["fde_va"]) == frame["fde"]
                  and int(b["trailing_nops"]) == len(tail) - u.program_end(tail), "boundary drift")
            marked[status] += 1
            if b["owner"] != (owner if window else "uncompared"):
                changed[b["owner"] + "->" + owner] += 1
            emit.append("boundaries")
        listed = ",".join(k + "=" + v for k, v in entries) or "-"
        line = "\t".join([f"{start:x}", f"{end:x}", str(n), str(m), str(cie), owner, status,
                          origins.get(start, "-"), listed, ",".join(sorted(hints)) or "-"]) + "\n"
        canonical.update(line.encode())
        for key in emit:
            writers[key].write(line)
    for fp in writers.values():
        fp.close()
    check(not boundaries and sum(marked.values()) == 457, "incomplete boundaries")
    check(counts["all"]["functions"] == 135313 and counts["all"]["fde"] == 7803680 and
          counts["all"]["lsda"] == 2667338, "whole target totals")
    check(sum(counts[k]["functions"] for k in ("equal", "padding", "different", "missing")) ==
          counts["qualified"]["functions"], "eligible partition")
    check(sum(other_windows.values()) + counts["qualified"]["functions"] == len(spans), "window partition")
    summary["other_windows"] = other_windows
    summary["all_rows_sha256"] = canonical.hexdigest()
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "inputs"}, sort_keys=True, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    ap.add_argument("--builds", type=Path, help="also compare the six builds of build.sh")
    args = ap.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    print(HERE.name, "target", SHA, flush=True)
    for folder in ("RE-012-i3927-node-runtime-first-party-logic-wave9/harness",
                   "RE-009-i3910-a-snapshot-vectors"):
        for suffix in ("Cargo.toml", "Cargo.lock", "dep/Cargo.toml", "dep/src/lib.rs", "probe.rs", "src/main.rs"):
            path = PACKETS / folder / suffix
            if path.is_file():
                fingerprint(path)
    fingerprint(Path("src/node115-db/src/snapshot.rs"))
    for path in [BULK / "compare.py", Path("tools/unwind_compare_115.py"), Path("tools/fde_extents.py")]:
        fingerprint(path)
    with Path(u.TARGET).open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        check(hashlib.sha256(data).hexdigest() == SHA == u.SHA256, "target")
        target = u.Image(data, u.TARGET_NAMES)
        join(target, out, args.builds)


if __name__ == "__main__":
    main()
