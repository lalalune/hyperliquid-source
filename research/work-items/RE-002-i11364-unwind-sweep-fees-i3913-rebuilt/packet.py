#!/usr/bin/env python3
"""Unwind records of three fees functions of node #115, from rebuilt objects of merged packets.

  packet.py                  check the stored compiled records against #115 and run the corruption controls
  packet.py --rebuild DIR    build the three harnesses, compare them, and require the stored records
  packet.py --write DIR      build them and write records.json and results.tsv

The node binary is read as data. Neither it nor a rebuilt program is ever run or linked.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools").is_dir() and (p / "research").is_dir())
ITEMS = ROOT / "research/work-items"
TRIPLE = "x86_64-unknown-linux-gnu"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

CASES = {
    0x3EBFDB0: ("RE-004-node115-agy-fees-solvency-rayon-helper", "bridge_producer_consumer6helper"),
    0x413C740: ("RE-004-node115-agy-fees-extra-dest-fractions-413c740", "collect_seq"),
    0x5B49E20: ("RE-010-i11390-state-part-clones", "UserState"),
}
HEADER = ("start", "packet", "result", "record", "symbol")


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def cargo(manifest, out, flags, *extra):
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS=" ".join(["-Csave-temps", f"-Clinker={shutil.which('true')}", "-Awarnings", *flags]))
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--target", TRIPLE, "--manifest-path", str(manifest),
                    "--target-dir", str(out), *extra], env=env, check=True)


def build(start, folder):
    """Build the harness that the packet of the function names; return its objects."""
    home, out = ITEMS / CASES[start][0], folder / f"{start:x}"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    if start == 0x3EBFDB0:  # without `-threads=4`, a flag of that packet that this LLVM rejects
        cargo(home / "Cargo.toml", out / "t", ["-Csymbol-mangling-version=v0"], "--locked")
    elif start == 0x413C740:
        spec = importlib.util.spec_from_file_location("fractions", home / "verify.py")
        packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packet)
        packet.prepare_workspace(out)
        cargo(out / "ws/Cargo.toml", out / "t", [])
    else:  # nothing is linked, so the C library of jemalloc is not built
        j = f"target.{TRIPLE}.jemalloc."
        cargo(home / "harness/Cargo.toml", out / "t", ["--cfg", "fee"], "--config", j + 'rustc-link-lib=["jemalloc"]',
              "--config", j + 'rustc-cfg=["prefixed"]')
    return sorted((out / "t" / TRIPLE / "release/deps").glob("*.rcgu.o"))


def plain(frame):
    """A record in JSON: hex for bytes."""
    return {"range": frame["range"], "cfa": frame["cfa"].hex(), "cie": frame["cie"].hex(), "personality": frame["personality"],
            "lsda": frame["lsda"] and frame["lsda"].hex(), "types": None if frame["types"] is None else list(frame["types"])}


def find(image, start, objects):
    """The record of the rebuilt function whose code equals #115 outside its relocation fields."""
    body, hits = image.body(start, image.fdes[start]["end"] - start), []
    for path in objects:
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":  # the bitcode of a unit
            continue
        o = unwind.Object(data)
        for names, section, at, size in o.functions():
            if size == len(body) and any(CASES[start][1] in n for n in names) and unwind.same_code(*o.body(section, at, size), body):
                hits.append((names[0], o.frame(section, at)))
    need(len(hits) == 1, f"{start:#x}: {len(hits)} rebuilt functions equal the node function")
    name, frame = hits[0]
    return {"start": f"{start:#x}", "packet": CASES[start][0], "symbol": name, "result": unwind.cause(frame, image.frame(start)),
            "record": registry.frame_digest(frame), "compiled": plain(frame)}


def table(rows):
    lines = ["\t".join(HEADER)]
    lines += ["\t".join([r["start"][2:], r["packet"], r["result"], r["record"], r["symbol"]]) for r in rows]
    return "\n".join(lines) + "\n"


def equal(row, image):
    return row["compiled"] == plain(image.frame(int(row["start"], 16)))


def flip(text, at):
    raw = bytearray.fromhex(text)
    raw[at] ^= 1
    return raw.hex()


def check():
    image, rows = unwind.load_target(), json.loads((HERE / "records.json").read_text())["records"]
    need([int(r["start"], 16) for r in rows] == sorted(CASES), "the stored records are not the three functions")
    need((HERE / "results.tsv").read_text() == table(rows), "results.tsv is not the table of records.json")
    rejected = 0
    for r in rows:
        need(r["result"] == "equal" and equal(r, image), f"{r['start']}: the stored record differs from #115")
        need(r["record"] == registry.frame_digest(image.frame(int(r["start"], 16))), f"{r['start']}: digest")
        c = r["compiled"]
        bad = [dict(c, range=c["range"] + 1), dict(c, personality="other"), dict(c, types=["other"])]
        bad += [dict(c, **{f: flip(c[f], at)}) for f in ("cfa", "cie", "lsda") if c[f] for at in range(len(c[f]) // 2)]
        for b in bad:
            need(not equal(dict(r, compiled=b), image), f"{r['start']}: a changed record was accepted")
        rejected += len(bad)
    for a, b in zip(rows, rows[1:] + rows[:1]):  # the record of another function
        need(not equal(dict(a, compiled=b["compiled"]), image), "a swapped record was accepted")
        rejected += 1
    fde = sum(16 + len(r["compiled"]["cfa"]) // 2 for r in rows)
    lsda = sum(len(r["compiled"]["lsda"] or "") // 2 for r in rows)
    print(f"verified {len(rows)} unwind records equal to #115 ({fde} FDE bytes, {lsda} exception table bytes); {rejected} controls rejected")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="the default")
    ap.add_argument("--rebuild", type=Path, metavar="DIR")
    ap.add_argument("--write", type=Path, metavar="DIR")
    args = ap.parse_args()
    folder = args.rebuild or args.write
    if folder:
        image, rows = unwind.load_target(), []
        for start in sorted(CASES):
            rows.append(find(image, start, build(start, folder.resolve())))
            shutil.rmtree(folder / f"{start:x}")
            print(f"built {start:#x}: code equal, unwind record {rows[-1]['result']}", flush=True)
        text = json.dumps({"target_sha256": hashlib.sha256((ROOT / unwind.TARGET).read_bytes()).hexdigest(), "records": rows}, indent=1, sort_keys=True) + "\n"
        if args.write:
            (HERE / "records.json").write_text(text)
            (HERE / "results.tsv").write_text(table(rows))
        need((HERE / "records.json").read_text() == text, "the rebuilt records differ from the stored ones")
        print("the rebuild gives the stored records")
    check()


if __name__ == "__main__":
    main()
