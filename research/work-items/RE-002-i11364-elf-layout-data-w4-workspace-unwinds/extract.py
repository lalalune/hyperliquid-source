#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w4: unwind + data harvest from [workspace] harnesses missed by w3.

w3/extract.py only built manifests containing "[package]", skipping 471 Cargo [workspace] harnesses
(313+ KB direct missing FDEs plus thousands of exact copies and uncovered .rodata/.data.rel.ro).
This script builds those [workspace] harnesses offline (--offline --locked --workspace, rustc 1.95.0,
-C save-temps -C linker=/usr/bin/true, never linked or run) across parallel build slots and extracts:
  1. Uncovered .eh_frame FDEs + .gcc_except_table LSDAs -> work/unwind-data/w4-extract/
  2. Uncovered .rodata/.data.rel.ro/.gcc_except_table data objects -> work/unwind-data/w4-data-extract/
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import time


def _raise_walk_error(error):
    raise error

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

spec_w3 = importlib.util.spec_from_file_location(
    "w3_extract", ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/extract.py")
W3 = importlib.util.module_from_spec(spec_w3)
spec_w3.loader.exec_module(W3)

sys.path.insert(0, str(ROOT / "research/work-items/RE-003-node115-elf-data-core-dec24-w1"))
import match as data_match  # noqa: E402

OUT = ROOT / "work/unwind-data/w4-extract"
DATA_OUT = ROOT / "work/unwind-data/w4-data-extract"
PLAN_PATH = ROOT / "work/unwind-data/w4-plan.tsv"
TRIPLE = "x86_64-unknown-linux-gnu"
FLAGS = "-C save-temps --cap-lints allow -C linker=/usr/bin/true"
CAP_BYTES = int(float(os.environ.get("TARGET_CAP_GB", "3.0")) * (1 << 30))


def workspace_crates(packet):
    base = ROOT / "research/work-items" / packet
    if not base.is_dir():
        return []
    found = []
    for lock in sorted(base.rglob("Cargo.lock")):
        folder = lock.parent
        toml = folder / "Cargo.toml"
        if not toml.is_file():
            continue
        text = toml.read_text(errors="replace")
        if "[workspace]" in text and "[package]" not in text:
            found.append(str(folder.relative_to(ROOT)))
    return found


def make_plan(target):
    todo, _ = W3.plan(target)
    by_pkt = {}
    for start, pkt in todo.items():
        by_pkt.setdefault(pkt, []).append(start)
    rows = []
    for pkt, starts in by_pkt.items():
        ws_list = workspace_crates(pkt)
        if not ws_list:
            continue
        fde_bytes = sum(W3.compare.record_bytes(target, s)[0] for s in starts)
        rows.append((fde_bytes, len(starts), pkt, ws_list))
    rows.sort(key=lambda r: (-r[0], -r[1], r[2]))
    PLAN_PATH.parent.mkdir(parents=True, exist_ok=True)
    PLAN_PATH.write_text(
        "fde_bytes\twindows\tpacket\tworkspaces\n"
        + "".join(f"{b}\t{n}\t{p}\t{" ".join(ws)}\n" for b, n, p, ws in rows)
    )
    return todo, rows


def dir_size(folder):
    total = 0
    if not folder.exists():
        return 0
    for base, _, files in os.walk(folder, onerror=_raise_walk_error):
        for name in files:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                pass
    return total


def build_workspace(ws_rel, slot_id, jobs):
    ws_dir = ROOT / ws_rel
    tdir = ROOT / "work/unwind-data" / f"w4-target-{slot_id}"
    tdir.mkdir(parents=True, exist_ok=True)
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(tdir),
        CARGO_INCREMENTAL="0",
        RUSTFLAGS=FLAGS,
    )
    t0 = time.time()
    cmd = [
        "cargo", "+1.95.0", "build", f"-j{jobs}", "--release",
        "--offline", "--locked", "--workspace", "--target", TRIPLE,
    ]
    try:
        proc = subprocess.run(cmd, cwd=ws_dir, env=env, capture_output=True, text=True, timeout=600)
        rc = proc.returncode
        note = "" if rc == 0 else (proc.stderr.splitlines()[-1] if proc.stderr.splitlines() else f"exit {rc}")
    except subprocess.TimeoutExpired:
        rc = -1
        note = "timeout 600s"
    except Exception as exc:
        rc = -2
        note = f"{type(exc).__name__}: {exc}"[:160]

    blobs = []
    if (tdir / TRIPLE).exists():
        blobs = list(W3.compare.objects(tdir / TRIPLE))
        for pat in ("*.o", "*.bc"):
            for p in (tdir / TRIPLE).rglob(pat):
                try:
                    p.unlink()
                except OSError:
                    pass
    # Clear workspace member fingerprints so later workspaces with identical member names (l, b, u, m) rebuild cleanly
    for manifest in ws_dir.rglob("Cargo.toml"):
        m = re.search(r"^\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", manifest.read_text(errors="replace"), re.M | re.S)
        if m:
            for fp in tdir.rglob(f".fingerprint/{m.group(1)}-*"):
                shutil.rmtree(fp, ignore_errors=True)
    if dir_size(tdir) > CAP_BYTES:
        shutil.rmtree(tdir, ignore_errors=True)
    return ws_rel, blobs, note, time.time() - t0


def run(target, limit, max_workspaces, workers, jobs, harvest_data):
    began = time.time()
    todo, rows = make_plan(target)
    OUT.mkdir(parents=True, exist_ok=True)
    DATA_OUT.mkdir(parents=True, exist_ok=True)

    found = set()
    for p in OUT.glob("*.json"):
        found |= {r["start"] for r in json.loads(p.read_text())["records"]}

    data_node = data_match.Node() if harvest_data else None
    data_found_addrs = set()
    for p in DATA_OUT.glob("*.json"):
        for rec in json.loads(p.read_text())["found"]:
            data_found_addrs.add((rec[0], len(bytes.fromhex(rec[2]))))

    # Build ordered list of workspaces not yet extracted
    work_list = []
    seen_ws = set()
    for _, _, pkt, ws_list in rows:
        for ws in ws_list:
            if ws in seen_ws:
                continue
            seen_ws.add(ws)
            out_path = OUT / (W3.extract.slug(ws) + ".json")
            if out_path.exists():
                continue
            work_list.append((pkt, ws))
            if max_workspaces and len(work_list) >= max_workspaces:
                break
        if max_workspaces and len(work_list) >= max_workspaces:
            break

    print(f"[w4] Plan: {len(todo):,d} open FDEs, {len(rows)} workspace packets, queuing {len(work_list)} workspaces "
          f"(workers={workers}, jobs={jobs}, limit={limit}s, harvest_data={harvest_data})", flush=True)

    slot_q = queue.Queue()
    for s in range(workers):
        slot_q.put(s)

    tot_fdes = 0
    tot_fde_b = 0
    tot_lsda_b = 0
    tot_data_b = 0

    def task(pkt, ws):
        slot = slot_q.get()
        try:
            res = build_workspace(ws, slot, jobs)
            return pkt, res
        finally:
            slot_q.put(slot)

    idx = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        in_flight = {}
        while (idx < len(work_list) and time.time() - began < limit) or in_flight:
            while idx < len(work_list) and len(in_flight) < workers and time.time() - began < limit:
                pkt, ws = work_list[idx]
                idx += 1
                fut = pool.submit(task, pkt, ws)
                in_flight[fut] = (pkt, ws)
            if not in_flight:
                break
            done_futs = []
            for fut in as_completed(list(in_flight)):
                done_futs.append(fut)
                break
            for fut in done_futs:
                in_flight.pop(fut)
                pkt, (ws, blobs, note, secs) = fut.result()
                # Match unwind records in main thread (no RAM duplication!)
                m = W3.Matcher(target, todo, found)
                res = m.add_objects(ws, blobs, note=note, seconds=secs)
                found |= m.rows.keys()
                fde_b = sum(len(bytes.fromhex(r["fde"])) for r in m.rows.values())
                lsda_b = sum(len(bytes.fromhex(r["lsda"])) for r in m.rows.values() if r.get("lsda"))
                tot_fdes += len(m.rows)
                tot_fde_b += fde_b
                tot_lsda_b += lsda_b
                doc = dict(
                    res, packet=pkt, found=len(m.rows),
                    fde_bytes=fde_b, lsda_bytes=lsda_b,
                    seconds=round(secs, 1),
                    records=[m.rows[s] for s in sorted(m.rows)],
                )
                out_path = OUT / (W3.extract.slug(ws) + ".json")
                if note and not m.rows:
                    print(f"[w4] FAIL {ws} ({secs:.1f}s): {note}", flush=True)
                else:
                    out_path.write_text(json.dumps(doc) + "\n")

                d_bytes = 0
                d_cnt = 0
                if harvest_data and blobs:
                    dm = data_match.Matcher(data_node, blobs).run()
                    new_found = []
                    for (addr, sz), (kind, blob, fn, field, extra) in sorted(dm.found.items()):
                        if kind == "lsda":
                            continue  # handled by w4 unwind shard
                        if (addr, sz) in data_found_addrs:
                            continue
                        data_found_addrs.add((addr, sz))
                        new_found.append([addr, kind, blob.hex(), fn, field, extra])
                        d_bytes += sz
                    d_cnt = len(new_found)
                    tot_data_b += d_bytes
                    if new_found:
                        d_path = DATA_OUT / (W3.extract.slug(ws) + ".json")
                        d_path.write_text(json.dumps(dict(
                            crate=ws, packet=pkt, objects=len(blobs),
                            bound=len(dm.bound), found=new_found,
                        )) + "\n")

                print(f"[w4] {ws}: {secs:.1f}s objs={len(blobs)} +{len(m.rows)} FDEs "
                      f"(FDE={fde_b:,d} B, LSDA={lsda_b:,d} B, HDR={len(m.rows)*8:,d} B, DATA={d_bytes:,d} B/{d_cnt}) "
                      f"| CUM: {tot_fdes:,d} FDEs, UNW+HDR={tot_fde_b+tot_lsda_b+tot_fdes*8:,d} B, DATA={tot_data_b:,d} B",
                      flush=True)

    # Clean up temp target dirs
    for s in range(workers):
        shutil.rmtree(ROOT / "work/unwind-data" / f"w4-target-{s}", ignore_errors=True)
    print(f"[w4] DONE in {time.time()-began:.1f}s: +{tot_fdes:,d} FDEs | "
          f"FDE={tot_fde_b:,d} B + LSDA={tot_lsda_b:,d} B + HDR={tot_fdes*8:,d} B = {tot_fde_b+tot_lsda_b+tot_fdes*8:,d} B | "
          f"EXTRA .rodata/.data.rel.ro={tot_data_b:,d} B", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--limit", type=float, default=900.0)
    ap.add_argument("--max", type=int, default=120)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--no-data", action="store_true")
    args = ap.parse_args()
    target = W3.unwind.load_target()
    if args.plan:
        todo, rows = make_plan(target)
        print(f"Plan: {len(todo):,d} open FDEs, {len(rows)} workspace packets ({sum(r[0] for r in rows):,d} direct FDE B)")
    if args.run:
        run(target, args.limit, args.max, args.workers, args.jobs, not args.no_data)


if __name__ == "__main__":
    main()
