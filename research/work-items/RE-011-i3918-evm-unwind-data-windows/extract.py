"""RE-011 #3918: keep the compiled unwind records of evm functions rebuilt by the evm harnesses.

MIT. Same method as RE-011-i3922-evm-rpc-unwind-data-windows/extract.py, for component evm: this script
runs harness builds of the packets listed in builds.tsv again and stores the FDE and exception-table
bytes of every compiled function that gives an evm .text window again, with the relocations inside
them, in the format of RE-002-node115-unwind-data-windows/extract.py, whose matcher it uses unchanged:
a compiled function counts for a window when its record has the same compared fields (frame digest),
its size is the window size, and its code is equal outside relocation fields. Symbol names are not used.

Wanted windows: registered node115 .text windows of component evm that span exactly one FDE whose FDE
is not inside any .eh_frame data window of another packet.

builds.tsv rows: packet, kind, argument, environment (KEY=VALUE words), name (defaults to the packet).
  sh     bash PACKET/build.sh ARGUMENT, ARGUMENT words with OUT replaced by the build directory;
         objects: every ELF *.o below OUT
  cargo  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
         in PACKET/ARGUMENT with RUSTFLAGS="-C save-temps"; objects: every ELF *.o below OUT

  A word @NAME in ARGUMENT stands for the build directory of the earlier row NAME (a chained build);
  such directories are kept until the run ends.

  extract.py [--build-root DIR] [--only PACKET...] [--keep]   one JSON per build in extract/

A build that fails is recorded with its error tail and kept nothing. Builds that already have an
extract JSON are skipped. Nothing built is executed, and neither is the node.
"""
import argparse
import bisect
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True
import unwind_compare_115 as unwind

SPEC = importlib.util.spec_from_file_location("unwind_extract", ROOT / "research/work-items/RE-002-node115-unwind-data-windows/extract.py")
X = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(X)
WI = ROOT / "research/work-items"
TRIPLE = "x86_64-unknown-linux-gnu"
OWN_SHARD = "research/data-windows/evm-unwind-eh-frame.json"
COMPONENT = "evm"


def builds():
    rows = []
    for line in (HERE / "builds.tsv").read_text().splitlines()[1:]:
        if line.strip():
            cells = line.split("\t") + ["", ""]
            packet, kind, arg, env, name = cells[:5]
            rows.append((name or packet, packet, kind, arg, dict(e.split("=", 1) for e in env.split())))
    return rows


def covered_fdes():
    out = []
    for path in sorted((ROOT / "research/data-windows").glob("*.json")):
        if str(path.relative_to(ROOT)) == OWN_SHARD:
            continue
        for w in json.loads(path.read_text()).get("data_windows", []):
            if w.get("target") == "node115" and w.get("section") == ".eh_frame":
                out.append((w["address"], w["address"] + w["size"]))
    return sorted(out)


def windows():
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    every = list(index.get("windows", []))
    for shard in index.get("shards", []):
        every += json.loads((ROOT / shard).read_text())["windows"]
    return every


def wanted_starts(target):
    cov = covered_fdes()
    lo = [c[0] for c in cov]
    rows = set()
    for w in windows():
        if not (w["target"] == "node115" and w["component"] == COMPONENT):
            continue
        f = target.fdes.get(w["start"])
        if not f or not f["end"] == w["end"]:
            continue
        i = bisect.bisect_right(lo, f["fde"]) - 1
        if i >= 0 and cov[i][1] > f["fde"]:
            continue
        rows.add(w["start"])
    return sorted(rows)


def build(packet, kind, arg, extra, out):
    if kind == "sh":
        words = [str(out) if a == "OUT" else str(out.parent / a[1:]) if a.startswith("@") else a for a in arg.split()]
        cmd, cwd, env = ["bash", str(WI / packet / "build.sh")] + words, ROOT, dict(os.environ, **extra)
    elif kind == "cargo":
        out.mkdir(parents=True, exist_ok=True)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE]
        cwd, env = WI / packet / arg, dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-C save-temps",
                                            CARGO_INCREMENTAL="0", **extra)
    else:
        raise SystemExit("unknown kind " + kind)
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    note = "" if r.returncode == 0 else ("exit %d: " % r.returncode) + " | ".join(r.stderr.strip().splitlines()[-3:])[:400]
    paths = sorted(p for p in out.rglob("*.o") if p.is_file()) if out.exists() else []
    return paths, note


def run(root, only, keep):
    target = unwind.load_target()
    starts = wanted_starts(target)
    print("wanted evm windows without an .eh_frame data window", len(starts))
    found = set()
    for path in sorted((HERE / "extract").glob("*.json")):
        found |= {r["start"] for r in json.loads(path.read_text())["records"]}
    needed = {a[1:] for _, _, _, arg, _ in builds() for a in arg.split() if a.startswith("@")}
    for name, packet, kind, arg, extra in builds():
        if only and name not in only:
            continue
        dest = HERE / "extract" / (name + ".json")
        if dest.exists():
            continue
        wanted = dict()
        for s in starts:
            if s not in found:
                wanted.setdefault(X.compare.digest(target.frame(s)), []).append(s)
        out = root / name
        paths, note = build(packet, kind, arg, extra, out)
        blobs = [b for b in (p.read_bytes() for p in paths) if b[:4] == b"\x7fELF"]
        got = X.records(blobs, wanted, target)
        rows = [got[s] for s in sorted(got)]
        found |= set(got)
        dest.write_text(json.dumps(dict(build=name, packet=packet, kind=kind, argument=arg, env=extra, note=note, records=rows), indent=1, sort_keys=True) + "\n")
        print(name, "objects", len(blobs), "records kept", len(rows), ("note " + note) if note else "", flush=True)
        if not keep and name not in needed:
            shutil.rmtree(out, ignore_errors=True)
            for side in (Path(str(out) + "-input"),):
                shutil.rmtree(side, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-root")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if args.build_root:
        run(Path(args.build_root), args.only, args.keep)
        return
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        run(Path(tmp), args.only, args.keep)


if __name__ == "__main__":
    main()
