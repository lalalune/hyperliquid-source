"""RE-011 #3922: keep the compiled unwind records of evm-rpc functions rebuilt by the evm-rpc harnesses.

MIT. The unwind comparisons of evm-rpc (RE-001-i11364-evm-rpc-batch4-unwind, -harness-unwind,
-forwarder-unwind, -server-glue-unwind) kept only verdicts. This script runs the same harness builds
again and stores the FDE and exception-table bytes of every compiled function that gives an evm-rpc
.text window again, with the relocations inside them, in the format of
RE-002-node115-unwind-data-windows/extract.py, whose matcher it uses: a compiled function counts for a
window when its record has the same compared fields (frame digest), its size is the window size, and
its code is equal outside relocation fields. Symbol names are not used.

Wanted windows: registered node115 .text windows of component evm-rpc that span exactly one FDE whose
FDE is not inside any .eh_frame data window of another packet.

  extract.py [--build-root DIR] [--only PACKET...]   one JSON per build in extract/

Nothing built is executed, and neither is the node. Builds need rustc 1.95.0 and the locked crates.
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
OWN_SHARD = "research/data-windows/evm-rpc-unwind-eh-frame.json"
SH = [("RE-011-i3922-evm-rpc-batch4-objects", "src/modelbin.model*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-server-macro", "target/release/deps/evm_rpc_api-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-register-error-debug", "target/release/deps/evm_rpc_rmd-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-log-bloom-filters", "target/release/deps/evm_rpc_api-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-json-from-str", "target/release/deps/evm_rpc_json-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-method-map-insert", "target/release/deps/evm_rpc_mi-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-tokio-timeouts", "target/release/deps/evm_rpc_tk-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-url-query-drop", "target/release/deps/evm_rpc_url-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-tcp-connect-drop", "target/release/deps/evm_rpc_tc-*.rcgu.o"),
      ("RE-011-i3922-evm-rpc-fxhash-str", "target/release/deps/evm_rpc_rh-*.rcgu.o")]
CARGO = [("RE-011-i3922-forwarder-response-drops",
          ["cargo", "+1.95.0", "rustc", "--locked", "-q", "--release", "--bin", "h174d300", "--", "-C", "save-temps"],
          dict(), "release/deps/h174d300-*.rcgu.o"),
         ("RE-011-i3922-jsonrpsee-server-glue",
          ["cargo", "+1.95.0", "build", "--offline", "--locked", "-q", "--release", "--target", TRIPLE],
          dict(RUSTFLAGS="-C save-temps"), TRIPLE + "/release/deps/app-*.rcgu.o")]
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
    """Starts of evm-rpc .text windows with one FDE of the same extent and no .eh_frame window yet."""
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    every = list(index.get("windows", []))
    for shard in index.get("shards", []):
        every += json.loads((ROOT / shard).read_text())["windows"]
    cov = covered_fdes()
    lo = [c[0] for c in cov]
    rows = set()
    for w in every:
        if not (w["target"] == "node115" and w["component"] == "evm-rpc"):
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
    print("wanted evm-rpc windows without an .eh_frame data window", len(starts))
    for packet in BUILDS:
        if only and packet not in only:
            continue
        paths = build(packet, root / packet)
        blobs = [b for b in (p.read_bytes() for p in paths) if b[:4] == b"\x7fELF"]
        found = X.records(blobs, wanted, target)
        rows = [found[s] for s in sorted(found)]
        text = json.dumps(dict(build=packet, records=rows), indent=1, sort_keys=True) + "\n"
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
