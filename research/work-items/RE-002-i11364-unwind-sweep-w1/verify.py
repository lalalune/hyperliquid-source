#!/usr/bin/env python3
"""RE-002 #11364 (Slice 1): bulk unwind comparison supplement for still-open compared #115 windows.

Supplement to RE-002-node115-unwind-comparison (106,143 windows) and RE-002-i11364-build-variants
(4,866 windows). Compiles previously unbuilt standalone .rs probes, Cargo.toml harnesses, and src/
crates offline with rustc 1.95.0 (59807616e) on Linux x86-64, reads every ELF object with the
reader and relocation-qualified code-binding rule of compare.py, and records every compared
single-FDE window that neither prior ledger has equal for (or that improves a prior padding /
call-site-ranges verdict to equal).

  verify.py                               recheck results.tsv against #115 & run controls (offline)
  verify.py --rustc-open [--max-files N]  compile standalone .rs probes in open packets
  verify.py --cargo-open [--max-crates N] compile unbuilt Cargo.toml harnesses in open packets
  verify.py --src-crates                  compile src/ crates and ingest their objects
  verify.py --report                      write results.tsv, records.jsonl, harnesses.tsv, summary.json

The captured #115 binary is parsed statically, never executed. Compiled harnesses are never run.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BULK = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
BV = ROOT / "research/work-items/RE-002-i11364-build-variants"
WORK = ROOT / "work/unwind-sweep-w1"

spec = importlib.util.spec_from_file_location("unwind_bulk_compare", BULK / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind

RANK = ("equal", "padding")


def combined_prior(ledger=None):
    """Best verdict per window across RE-002-node115-unwind-comparison and RE-002-i11364-build-variants."""
    out = {va: row[0] for va, row in (ledger or compare.ledger()).items()}
    for line in (BV / "results.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        p = line.split("\t")
        va, res = int(p[0], 16), p[3]
        cur = out.get(va)
        if cur is None or (res in RANK and (cur not in RANK or RANK.index(res) < RANK.index(cur))):
            out[va] = res
    return out


def later_variant_rows(ledger=None):
    """Windows whose build-variants verdict differs from the bulk ledger: start -> (bulk verdict, result, record).

    Build-variants kept growing after this supplement was measured, so it may now hold a window that
    this supplement also compared.
    """
    bulk = {va: row[0] for va, row in (ledger or compare.ledger()).items()}
    out = {}
    for line in (BV / "results.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        p = line.split("\t")
        out[int(p[0], 16)] = (bulk.get(int(p[0], 16), "-"), p[3], p[4])
    return out


def window_owners():
    """Window start -> owning packet name from research/byte-windows*.json."""
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    out = {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        path = w.get("source", {}).get("path", "")
        if path.startswith("research/work-items/"):
            out.setdefault(w["start"], path.split("/")[2])
        elif path.startswith("src/"):
            out.setdefault(w["start"], path.split("/")[1])
    return out


def make_filtered_ledger(target, prior):
    """Ledger whose size index only tracks windows not already equal in prior ledgers (10x faster)."""
    ledger = compare.Ledger(target, WORK / "ledger.pickle")
    keep = {s for s in ledger.windows if prior.get(s) != "equal"}
    ledger.sizes = defaultdict(list)
    for start in keep:
        fde = target.fdes[start]
        ledger.sizes[fde["end"] - start].append(start)
    ledger.masked.cache_clear()
    return ledger


def discover_open_packets(ledger, prior, owners):
    """Map open packet -> count of still-not-equal compared single-FDE windows."""
    counts = Counter()
    for start in ledger.windows:
        if prior.get(start) == "equal":
            continue
        row = ledger.rows.get(start)
        if row and compare.verdict(row) == "equal":
            continue
        counts[owners.get(start, "-")] += 1
    return counts


def run_rustc_open(ledger, prior, owners, jobs, max_files=0):
    """Compile standalone .rs probes in open packets with rustc 1.95.0 (4-way parallel)."""
    done = {h["name"] for h in ledger.harnesses}
    counts = discover_open_packets(ledger, prior, owners)
    candidates = []
    for pkt, cnt in counts.most_common():
        d = ROOT / "research/work-items" / pkt
        if pkt == "-" or not d.is_dir():
            continue
        cargo_dirs = [str(c.parent) for c in d.rglob("Cargo.toml")]
        for rs in sorted(d.rglob("*.rs")):
            s = str(rs)
            if any(s.startswith(cd + "/") for cd in cargo_dirs):
                continue
            rel = str(rs.relative_to(ROOT))
            if rel in done:
                continue
            candidates.append((cnt, rs, rel))
    if max_files > 0:
        candidates = candidates[:max_files]
    print(f"rustc-open: {len(candidates)} standalone .rs files across open packets (jobs={jobs})", flush=True)
    if not candidates:
        return
    WORK.mkdir(parents=True, exist_ok=True)
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        added_total = eq_total = ok_files = 0
        with tempfile.TemporaryDirectory(dir=WORK) as folder, ThreadPoolExecutor(jobs) as pool:
            # Submit in chunks of 200 to keep memory & temp files bounded
            for base in range(0, len(candidates), 200):
                chunk = candidates[base:base + 200]
                tasks = [(rel, pool.submit(compare.compile_file, rs, Path(folder) / f"{base + i}.o"))
                         for i, (_, rs, rel) in enumerate(chunk)]
                for rel, task in tasks:
                    blob, note = task.result()
                    if blob:
                        ok_files += 1
                    row = ledger.add_objects(rel, [blob] if blob else [], note)
                    added_total += row["new_windows"]
                    eq_total += row["new_equal"]
                # Clean chunk .o files
                for of in Path(folder).glob("*.o"):
                    of.unlink()
                ledger.save()
                print(f"  rustc progress: {min(base + 200, len(candidates))}/{len(candidates)} "
                      f"(compiled={ok_files}, new_windows={added_total}, new_equal={eq_total})", flush=True)
    finally:
        compare.SAME = same


def build_crate_once(ledger, crate, jobs):
    """Release-build one Cargo crate offline and ingest all its .o objects, then clean up .o/.bc."""
    out = WORK / "cargo-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=compare.FLAGS)
    words = ("build", f"-j{jobs}", "--release", "--offline", "--locked", "--target", compare.TRIPLE)
    began = time.time()
    name = str(crate.resolve().relative_to(ROOT))
    note = compare.cargo(crate, env, *words)
    if "no matching package" in note or "failed to" in note or "unable to" in note:
        compare.cargo(crate, env, "fetch", "--offline", "--locked")
        note = compare.absent(compare.cargo(crate, env, *words))
    if "cannot update the lock file" in note or "no Cargo.lock" in note or "lock file" in note:
        # Retry offline without --locked (still strictly offline; does not modify Cargo.lock if copied,
        # or restore Cargo.lock if modified)
        lock_file = crate / "Cargo.lock"
        had_lock = lock_file.exists()
        old_lock = lock_file.read_bytes() if had_lock else None
        try:
            words_nolock = ("build", f"-j{jobs}", "--release", "--offline", "--target", compare.TRIPLE)
            note = compare.cargo(crate, env, *words_nolock)
        finally:
            if had_lock:
                lock_file.write_bytes(old_lock)
            elif lock_file.exists():
                lock_file.unlink()
    objs = list(compare.objects(out / compare.TRIPLE)) if (out / compare.TRIPLE).exists() else []
    res = ledger.add_objects(name, objs, note, time.time() - began)
    for pattern in ("*.o", "*.bc"):
        if (out / compare.TRIPLE).exists():
            for path in (out / compare.TRIPLE).rglob(pattern):
                path.unlink()
    for manifest in crate.rglob("Cargo.toml"):
        pkg = re.search(r"^\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", manifest.read_text(errors="replace", encoding="utf-8"), re.M | re.S)
        for folder in out.rglob(f".fingerprint/{pkg[1]}-*") if pkg else ():
            shutil.rmtree(folder, ignore_errors=True)
    return res


def run_cargo_open(ledger, prior, owners, jobs, max_crates=0, min_open=1, retry_failed=False):
    """Compile unbuilt Cargo.toml harnesses in open packets sorted by open window count."""
    done = {h["name"] for h in ledger.harnesses if not (retry_failed and h["functions"] == 0)}
    counts = discover_open_packets(ledger, prior, owners)
    crates = []
    seen_dirs = set()
    for pkt, cnt in counts.most_common():
        if cnt < min_open:
            break
        d = ROOT / "research/work-items" / pkt
        if pkt == "-" or not d.is_dir():
            continue
        for manifest in sorted(d.rglob("Cargo.toml")):
            cdir = manifest.parent
            rel = str(cdir.relative_to(ROOT))
            if rel in done or rel in seen_dirs:
                continue
            # Skip member crates inside a workspace if the workspace root is already in this packet
            if any(str(p.relative_to(ROOT)) in seen_dirs for p in cdir.parents if p.is_relative_to(d)):
                continue
            seen_dirs.add(rel)
            crates.append((cnt, pkt, cdir, rel))
    if max_crates > 0:
        crates = crates[:max_crates]
    print(f"cargo-open: {len(crates)} unbuilt Cargo.toml crates (min_open={min_open}, jobs={jobs})", flush=True)
    if not crates:
        return
    WORK.mkdir(parents=True, exist_ok=True)
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        for idx, (cnt, pkt, cdir, rel) in enumerate(crates, 1):
            row = build_crate_once(ledger, cdir, jobs)
            ledger.save()
            print(f"  [{idx}/{len(crates)}] ({cnt}w {pkt}) {rel}: "
                  f"fn={row['functions']} bound={row['bound']} +win={row['new_windows']} +eq={row['new_equal']} "
                  f"{row['seconds']}s {row['note'][:60]}", flush=True)
    finally:
        compare.SAME = same


def run_src_crates(ledger, jobs):
    """Compile top-level src/ crates offline and ingest their objects."""
    done = {h["name"] for h in ledger.harnesses}
    crates = sorted(p.parent for p in (ROOT / "src").glob("*/Cargo.toml"))
    crates = [c for c in crates if str(c.relative_to(ROOT)) not in done]
    print(f"src-crates: {len(crates)} crates under src/", flush=True)
    WORK.mkdir(parents=True, exist_ok=True)
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        for idx, cdir in enumerate(crates, 1):
            row = build_crate_once(ledger, cdir, jobs)
            ledger.save()
            print(f"  [src {idx}/{len(crates)}] {cdir.relative_to(ROOT)}: "
                  f"fn={row['functions']} bound={row['bound']} +win={row['new_windows']} +eq={row['new_equal']} "
                  f"{row['seconds']}s {row['note'][:60]}", flush=True)
    finally:
        compare.SAME = same


def compiled_record(ledger, start, ident):
    path = ledger.path.with_suffix(".disagreements")
    if not path.exists():
        return {}
    key = f"{start:x}"
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row["start"] == key and row["record"] == ident:
            return {k: row[k] for k in ("cfa", "lsda", "sites") if k in row}
    return {}


def report(ledger, target, prior, owners):
    names = [h["name"] for h in ledger.harnesses]
    rows = ["start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol"]
    records = []
    totals = defaultdict(Counter)
    by_packet = defaultdict(Counter)
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows:
            continue
        result = compare.verdict(row)
        before = prior.get(start, "-")
        better = result in RANK and (before not in RANK or RANK.index(result) < RANK.index(before))
        if before != "-" and not better:
            continue
        ident, (_, harness, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == result)
        packet = owners.get(start, "-")
        rows.append(f"{start:x}\t{packet}\t{before}\t{result}\t{ident}\t{len(row)}\t{literal}\t{names[harness]}\t{symbol}")
        fde, lsda = compare.record_bytes(target, start)
        group = "open" if before == "-" else "improved"
        totals[f"{group}.{result}"].update(
            windows=1, fde_bytes=fde, lsda_bytes=lsda, under_8_literal_bytes=int(literal < compare.WEAK)
        )
        by_packet[packet].update(windows=1, equal=int(result == "equal"))
        if result != "equal":
            records.append(dict(start=f"{start:x}", result=result, record=ident, harness=names[harness],
                                symbol=symbol, **compiled_record(ledger, start, ident)))
    (HERE / "results.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (HERE / "records.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records), encoding="utf-8")
    hkeys = ("name", "functions", "bound", "new_windows", "new_equal", "note")
    (HERE / "harnesses.tsv").write_text(
        "id\t" + "\t".join(hkeys) + "\n" + "".join(
            f"{i}\t" + "\t".join(str(h[k]) for k in hkeys) + "\n" for i, h in enumerate(ledger.harnesses)
        )
    , encoding="utf-8")
    out = {
        "target_sha256": unwind.SHA256,
        "rustc": "1.95.0 (59807616e 2026-04-14)",
        "harnesses_attempted": len(ledger.harnesses),
        "harnesses_with_functions": sum(1 for h in ledger.harnesses if h["functions"] > 0),
        "totals": {k: dict(v) for k, v in sorted(totals.items())},
        "top_packets": {k: dict(v) for k, v in sorted(by_packet.items(), key=lambda kv: (-kv[1]["windows"], kv[0]))[:40]},
    }
    (HERE / "summary.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def check(target, rows=None, records=None, ledger=None):
    windows = compare.registry_windows(target)
    ledger = ledger or compare.ledger()
    prior = combined_prior(ledger)
    later = later_variant_rows(ledger)
    if rows is None:
        rows = [line.split("\t") for line in (HERE / "results.tsv").read_text(encoding="utf-8").splitlines()[1:]]
    if records is None:
        text = (HERE / "records.jsonl").read_text(encoding="utf-8")
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    kept = {r["start"]: r for r in records}
    totals, dropped = defaultdict(Counter), 0
    seen_vas = set()
    for start, packet, before, result, ident, seen, literal, build, symbol in rows:
        va = int(start, 16)
        unwind.require(va not in seen_vas, f"{start}: duplicate row")
        seen_vas.add(va)
        if va not in windows:
            dropped += 1
        frame = target.frame(va)
        unwind.require((compare.digest(frame) == ident) == (result == "equal"), f"{start}: verdict {result}")
        # Build-variants may have matched the same window since: then it must hold this very record,
        # and the prior named here must still be the bulk ledger's verdict. The one other allowed change
        # is a later kept build that closed the window in the bulk ledger (compare.closed_by_kept_build).
        unwind.require(prior.get(va, "-") == before or later.get(va) == (before, result, ident)
                       or compare.closed_by_kept_build(target, va, before, ledger),
                       f"{start}: prior verdict changed")
        if result == "padding":
            cfa = bytes.fromhex(kept[start]["cfa"])
            unwind.require(cfa != frame["cfa"] and unwind.trimmed(cfa) == unwind.trimmed(frame["cfa"]),
                           f"{start}: padding mismatch")
        elif result != "equal":
            unwind.require(start in kept, f"{start}: missing compiled record")
        fde, lsda = compare.record_bytes(target, va)
        totals[f"{'open' if before == '-' else 'improved'}.{result}"].update(
            windows=1, fde_bytes=fde, lsda_bytes=lsda, under_8_literal_bytes=int(int(literal) < compare.WEAK)
        )
    saved = json.loads((HERE / "summary.json").read_text(encoding="utf-8"))
    unwind.require({k: dict(v) for k, v in sorted(totals.items())} == saved["totals"], "totals mismatch")
    return len(rows), dropped, saved["totals"]


def controls(target):
    rows = [line.split("\t") for line in (HERE / "results.tsv").read_text(encoding="utf-8").splitlines()[1:]]
    text = (HERE / "records.jsonl").read_text(encoding="utf-8")
    records = [json.loads(line) for line in text.splitlines() if line.strip()]
    equal = next(i for i, r in enumerate(rows) if r[3] == "equal")
    other = next((i for i, r in enumerate(rows) if r[3] != "equal"), None)
    padded = next((i for i, r in enumerate(rows) if r[3] == "padding"), None)
    cases = []
    bad = [list(r) for r in rows]
    bad[equal][4] = ("0" if bad[equal][4][0] != "0" else "1") + bad[equal][4][1:]
    cases.append(("equal record digest altered", bad, records))
    bad = [list(r) for r in rows]
    bad[equal][3] = "padding"
    cases.append(("equal window relabelled padding", bad, records))
    bad = [list(r) for r in rows]
    bad[equal][2] = "call-site-ranges"
    cases.append(("prior result invented", bad, records))
    bad = [list(r) for r in rows]
    del bad[equal]
    cases.append(("one equal window dropped", bad, records))
    bad = [list(r) for r in rows] + [list(rows[equal])]
    cases.append(("duplicate window row", bad, records))
    if other is not None:
        bad = [list(r) for r in rows]
        bad[other][4] = compare.digest(target.frame(int(bad[other][0], 16)))
        cases.append(("differing window claimed equal", bad, records))
    if padded is not None:
        start = rows[padded][0]
        changed = [dict(r, cfa=r["cfa"][:-2] + ("00" if r["cfa"][-2:] != "00" else "01")) if r["start"] == start
                   else r for r in records]
        cases.append(("padding record changed in its program", rows, changed))
    out = []
    for name, case_rows, case_records in cases:
        try:
            check(target, case_rows, case_records)
            out.append((name, "ACCEPTED"))
        except Exception:
            out.append((name, "rejected"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rustc-open", action="store_true")
    ap.add_argument("--cargo-open", action="store_true")
    ap.add_argument("--src-crates", action="store_true")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--max-crates", type=int, default=0)
    ap.add_argument("--min-open", type=int, default=1)
    ap.add_argument("--retry-failed", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()

    target = unwind.load_target()
    if args.rustc_open or args.cargo_open or args.src_crates or args.report:
        prior = combined_prior()
        owners = window_owners()
        ledger = make_filtered_ledger(target, prior)
        if args.rustc_open:
            run_rustc_open(ledger, prior, owners, args.jobs, args.max_files)
        if args.src_crates:
            run_src_crates(ledger, args.jobs)
        if args.cargo_open:
            run_cargo_open(ledger, prior, owners, args.jobs, args.max_crates, args.min_open, args.retry_failed)
        if args.report:
            out = report(ledger, target, prior, owners)
            print("REPORT:", json.dumps(out["totals"], indent=1), flush=True)

    rows, dropped, totals = check(target)
    print(f"{rows} windows rechecked against #115 ({dropped} no longer registered as compared)")
    print(json.dumps(totals, indent=1))
    ctrl = controls(target)
    for name, outcome in ctrl:
        print(f"control: {name}: {outcome}")
    unwind.require(all(outcome == "rejected" for _, outcome in ctrl), "a negative control was accepted")


if __name__ == "__main__":
    main()
