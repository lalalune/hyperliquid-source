"""RE-007 #3920: keep the compiled unwind records of dex-registry functions rebuilt by the dex-registry harnesses.

MIT. Clone of RE-011-i3922-evm-rpc-unwind-data-windows/extract.py for component dex-registry. It runs the
release builds of dex-registry harness packets again, with the RUSTFLAGS their READMEs give, and stores the
FDE and exception-table bytes of every compiled function that gives a dex-registry .text window again, with
the relocations inside them, in the format of RE-002-node115-unwind-data-windows/extract.py, whose matcher
it uses: a compiled function counts for a window when its record has the same compared fields (frame
digest), its size is the window size, and its code is equal outside relocation fields. Symbol names are
not used.

Wanted windows: registered node115 .text windows of component dex-registry (first-party and dependency)
that span exactly one FDE whose FDE is not inside any .eh_frame data window of another packet.

  extract.py [--build-root DIR] [--only PACKET...]   one JSON per build in extract/

Nothing built is executed, and neither is the node. Builds need rustc 1.95.0 and the vendored crates.
"""
import argparse
import bisect
import importlib.util
import json
import os
from pathlib import Path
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
OWN_SHARD = "research/data-windows/dex-registry-unwind-eh-frame.json"
LIMIT70 = "-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
PLAIN = "-C save-temps -C symbol-mangling-version=v0"
SH = []
CARGO = [("RE-007-node115-dex-registry-identity-batch-9", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=LIMIT70), "release/deps/*.rcgu.o"),
         ("RE-007-node115-dex-registry-identity-batch-10", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=LIMIT70), "release/deps/*.rcgu.o"),
         ("RE-007-node115-dex-registry-identity-batch-12", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=PLAIN), "release/deps/*.rcgu.o")]
BUILDS = [p for p, _ in SH] + [c[0] for c in CARGO]


def covered_fdes():
    """(start, end) of every node115 .eh_frame data window outside the shard of this packet."""
    out = []
    for path in sorted((ROOT / "research/data-windows").glob("*.json")):
        if str(path.relative_to(ROOT)) == OWN_SHARD:
            continue
        for w in json.loads(path.read_text()).get("data_windows", []):
            if w.get("target") == "node115" and w.get("section") == ".eh_frame":
                out.append((w["address"], w["address"] + w["size"]))
    return sorted(out)


def wanted_starts(target):
    """Starts of dex-registry .text windows with one FDE of the same extent and no .eh_frame window yet."""
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    every = list(index.get("windows", []))
    for shard in index.get("shards", []):
        every += json.loads((ROOT / shard).read_text())["windows"]
    cov = covered_fdes()
    lo = [c[0] for c in cov]
    rows = set()
    for w in every:
        if not (w["target"] == "node115" and w["component"] == "dex-registry"):
            continue
        f = target.fdes.get(w["start"])
        if not f or not f["end"] == w["end"]:
            continue
        i = bisect.bisect_right(lo, f["fde"]) - 1
        if i >= 0 and cov[i][1] > f["fde"]:
            continue
        rows.add(w["start"])
    return sorted(rows)


def build(packet, out):
    """Run one harness build into out (reused when it exists); return its object files."""
    for name, pattern in SH:
        if name == packet:
            if not out.exists():
                subprocess.run(["sh", str(WI / packet / "build.sh"), str(out)], cwd=ROOT, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return sorted(out.glob(pattern))
    for name, cmd, env, pattern in CARGO:
        if name == packet:
            if not out.exists():
                out.mkdir(parents=True)
                full = dict(os.environ, CARGO_TARGET_DIR=str(out))
                full.update(env)
                subprocess.run(cmd, cwd=WI / packet / "harness", check=True, env=full)
            return sorted(out.glob(pattern))
    raise SystemExit("unknown build " + packet)


def run(root, only):
    target = unwind.load_target()
    starts = wanted_starts(target)
    wanted = dict()
    for s in starts:
        wanted.setdefault(X.compare.digest(target.frame(s)), []).append(s)
    print("wanted dex-registry windows without an .eh_frame data window", len(starts))
    for packet in BUILDS:
        if only and packet not in only:
            continue
        paths = build(packet, root / packet)
        blobs = [b for b in (p.read_bytes() for p in paths) if b[:4] == b"\x7fELF"]
        found = X.records(blobs, wanted, target)
        rows = [found[s] for s in sorted(found)]
        text = json.dumps(dict(build=packet, records=rows), indent=1) + "\n"
        (HERE / "extract" / (packet + ".json")).write_text(text)
        print(packet, "objects", len(blobs), "records kept", len(rows))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-root")
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    if args.build_root:
        run(Path(args.build_root), args.only)
        return
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        run(Path(tmp), args.only)


if __name__ == "__main__":
    main()
