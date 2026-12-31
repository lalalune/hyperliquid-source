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
SH = [("RE-007-node115-container-drops", "objects/*.rcgu.o")]
CARGO = [("RE-007-node115-dex-registry-identity-batch-9", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=LIMIT70), "release/deps/*.rcgu.o"),
         ("RE-007-node115-dex-registry-identity-batch-10", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=LIMIT70), "release/deps/*.rcgu.o"),
         ("RE-007-node115-dex-registry-identity-batch-12", ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
          dict(RUSTFLAGS=PLAIN), "release/deps/*.rcgu.o")]
SFB_ENV = dict(CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
# RE-002-node115-serde-family-b/build.sh with its builds.txt, without its linker override (a cross-build device
# that also stops the build scripts on a Linux host); objects are taken before linking.
CARGO += [("RE-002-node115-serde-family-b@" + f, ["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
           "--target", TRIPLE, "--features", f.replace("+", ",")], SFB_ENV, TRIPLE + "/release/deps/*.rcgu.o")
          for f in ("rmp+content", "json+content", "second+content")]
CARGO += [("RE-004-i3908-p02g-order-core-pretty", ["cargo", "+1.95.0", "build", "--quiet", "--release", "--target", TRIPLE,
           "--offline", "--locked"], dict(RUSTFLAGS="-C save-temps"), TRIPLE + "/release/deps/*.o")]
ENGINE = ["RE-012-node115-state-encoders"]
PROBE = ["RE-007-node115-dex-registry-st1-cancel-twins"]
OBJECT = ["RE-010-node115-clearinghouse-row-collect"]
B4 = ["RE-007-node115-dex-registry-identity-batch-4", "RE-007-node115-dex-registry-identity-batch-7",
      "RE-007-node115-dex-registry-identity-batch-8"]
BUILDS = [c[0] for c in CARGO] + [p for p, _ in SH] + B4 + ENGINE + PROBE + OBJECT


def object_build(packet, out):
    """compile_sources() of a verify.py that parses its objects with d.Object (OBJECT); d.Object is wrapped to
    keep each object, which are written to out."""
    spec = importlib.util.spec_from_file_location("dexreg_object", WI / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not out.exists():
        out.mkdir(parents=True)
        blobs, parse = [], mod.d.Object
        mod.d.Object = lambda b: blobs.append(b) or parse(b)
        try:
            mod.compile_sources()
        finally:
            mod.d.Object = parse
        for i, b in enumerate(blobs):
            (out / ("%04d.o" % i)).write_bytes(b)
    return sorted(out.glob("*.o"))


def probe_build(packet, out):
    """The probe builds of a verify.py with build(probe, patches=...) and specs.json (PROBE), as its --rebuild runs
    them; its functions() is wrapped to keep each object it parses, which are written to out."""
    spec = importlib.util.spec_from_file_location("dexreg_probe", WI / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not out.exists():
        out.mkdir(parents=True)
        blobs, parse = [], mod.functions
        mod.functions = lambda b: blobs.append(b) or parse(b)
        specs = json.loads((WI / packet / "specs.json").read_text())
        for probe in sorted({w["probe"] for w in specs["windows"]}):
            mod.build(probe, patches=specs.get("patches", []))
        for i, b in enumerate(blobs):
            (out / ("%04d.o" % i)).write_bytes(b)
    return sorted(out.glob("*.o"))


def engine_build(packet, out):
    """Every configuration of an RE-012 engine packet (ENGINE), compiled by that engine into out/c."""
    spec = importlib.util.spec_from_file_location("dexreg_engine", WI / packet / "engine.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not out.exists():
        out.mkdir(parents=True)
        mod.build(WI / packet, out / "c", json.loads((WI / packet / "packet.json").read_text()))
    return sorted(p for p in out.glob("c/*/release/deps/*.rcgu.o") if ".rcgu.o.rcgu" not in p.name)


def b4_build(packet, out):
    """Every (cfg, codegen units) pair of the PLAN of a batch built on the batch-4 harness, with its build helpers."""
    spec = importlib.util.spec_from_file_location("dexreg_b_" + packet[-1], WI / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    b4 = getattr(mod, "b4", mod)
    pairs = sorted({(cfg, units) for cfg, units, _ in mod.PLAN})
    if not out.exists():
        out.mkdir(parents=True)
        cmd = b4.rustc_command(str(out / "cargo"))
        for i, (cfg, units) in enumerate(pairs):
            b4.build(cmd, out / str(i), cfg, units)
    return [p for i in range(len(pairs)) for p in sorted((out / str(i)).glob("*.rcgu.o")) if ".rcgu.o.rcgu" not in p.name]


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
                subprocess.run(["bash", str(WI / packet / "build.sh"), str(out)], cwd=ROOT, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return sorted(out.glob(pattern))
    for name, cmd, env, pattern in CARGO:
        if name == packet:
            if not out.exists():
                out.mkdir(parents=True)
                full = dict(os.environ, CARGO_TARGET_DIR=str(out))
                full.update(env)
                r = subprocess.run(cmd, cwd=WI / packet.split("@")[0] / "harness", env=full)
                # The objects are kept before linking; a failed final link (the serde-family-b binary has no
                # allocator symbols) leaves them complete, a failed compile leaves none.
                if r.returncode and not list(out.glob(pattern)):
                    raise SystemExit(packet + " build failed")
            return sorted(out.glob(pattern))
    if packet in B4:
        return b4_build(packet, out)
    if packet in ENGINE:
        return engine_build(packet, out)
    if packet in PROBE:
        return probe_build(packet, out)
    if packet in OBJECT:
        return object_build(packet, out)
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
