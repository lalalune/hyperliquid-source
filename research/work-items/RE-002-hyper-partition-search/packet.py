"""Hyper, h2, Axum and Tower functions of node #115 from generated drivers with varied codegen partitions.

Without arguments: replay records.json and bodies.bin against the target, with negative controls.
--rebuild DIR: build the dependency sets and drivers of plan.json below DIR (new or empty) and search again.
--write: with --rebuild, store records.json and bodies.bin and write the registry shard.
The drivers are compiled and read as object files. They are never run.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
_spec = importlib.util.spec_from_file_location("packet_idna", ITEMS / "RE-002-node115-part-vendored-crates-14-idna/packet.py")
K = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(K)
S, require = K.S, K.require
HERE = Path(__file__).resolve().parent
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]


def run(command, **options):
    done = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)
    require(done.returncode == 0, "command failed: %s\n%s" % (command[:4], done.stdout[-1500:]))
    return done.stdout


def cargo(root, target, *more, **env):
    return run(["cargo", "+1.95.0", "build", "--lib", "--release", "--offline", "--locked", "-v", "-j5", *more], cwd=root,
               env=dict(os.environ, CARGO_TARGET_DIR=str(target), **env))


def client_set(root, _):
    """Hyper 0.14.16 with hyper-tls, from the inputs of RE-002-tls-shutdown-conversion."""
    harness = ITEMS / "RE-002-i3929-hyper-fork-tls-tracing-log-census/harness"
    conversion = ITEMS / "RE-002-tls-shutdown-conversion"
    (root / "src").mkdir(parents=True)
    shutil.copy(harness / "Cargo.toml", root)
    shutil.copy(conversion / "Cargo.lock", root)
    for name in ("lib.rs", "main.rs"):
        shutil.copy(harness / "src" / name, root / "src")
    cargo(root, root / "target", "--features", "hyper/stream", RUSTFLAGS="-C save-temps")
    deps = root / "target/release/deps"
    flags = ["-L", "dependency=%s" % deps]
    for name in ("hyper", "hyper_tls", "tokio", "openssl", "tikv_jemallocator", "tokio_native_tls", "h2", "http", "bytes"):
        found = sorted(deps.glob("lib%s-*.rlib" % name))
        if found:
            flags += ["--extern", "%s=%s" % (name, found[0])]
    split = root / "split"
    split.mkdir()
    run(RUSTC + flags + ["--crate-name", "conversion", "--crate-type", "rlib", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                         "--out-dir", split, conversion / "conversion.rs"])
    return flags + ["--extern", "conversion=%s/libconversion.rlib" % split, "-L", "dependency=%s" % split]


def axum_set(root, config):
    """Axum 0.6.20 on Hyper 0.14.29 together with Hyper 0.14.16; config holds cargo --config lines."""
    (root / "src").mkdir(parents=True)
    for name, to in (("Cargo.toml", "Cargo.toml"), ("Cargo.lock", "Cargo.lock"), ("lib.rs", "src/lib.rs")):
        shutil.copy(HERE / "axum" / name, root / to)
    registry = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/src"
    for crate, fork in (("hyper-0.14.16", "hyper-fork"), ("hyper-tls-0.5.0", "hyper-tls-fork")):
        source = sorted(registry.glob("*/" + crate))
        require(bool(source), "%s is not in the cargo registry; run cargo fetch" % crate)
        shutil.copytree(source[0] / "src", root / fork / "src")
        shutil.copy(HERE / "axum" / (fork + ".toml"), root / fork / "Cargo.toml")
    log = cargo(root, root / "target", *[x for line in config for x in ("--config", line)])
    line = next(x for x in log.splitlines() if "--crate-name ax_probe" in x)
    flags = ["-L", "dependency=%s/target/release/deps" % root]
    for extern in re.findall(r"--extern (\S+)", line):
        flags += ["--extern", extern.replace(".rmeta", ".rlib")]
    for native in sorted((root / "target/release/build").glob("tikv-jemalloc-sys-*/out/build/lib")):
        flags += ["-L", "native=%s" % native]
    return flags


def drive(kind, flags, build, out):
    """Generate and compile one driver; return its functions as packet_idna.compile_one does."""
    family, seed, units = build["family"], build["seed"], build["units"]
    source = out / "src"
    run([sys.executable, "-B", HERE / ("gen_%s.py" % kind), seed, source, family])
    partition = ["-Ccodegen-units=%d" % units]
    if kind == "client":
        run(RUSTC + flags + ["--crate-name", "stream", "--crate-type", "rlib", "-Cembed-bitcode=yes", "-Ccodegen-units=16",
                             "--out-dir", out, source / "library.rs"])
        flags = flags + ["-L", "dependency=%s" % out, "--extern", "stream=%s/libstream.rlib" % out]
    run(RUSTC + flags + ["--crate-name", "driver"] + partition + ["-Csave-temps", "-Clto=thin", "--out-dir", out, source / "main.rs"])
    functions, shared = {}, {}
    for path in sorted(out.glob("driver.*rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            found, data = S.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                functions.setdefault((name, body), (name, body, fields))
    shutil.rmtree(out)
    sizes = K.collections.defaultdict(set)
    for name, body, _ in functions.values():
        sizes[name].add(len(body))
    resolve = lambda f, w: shared.get(w[1], w) if w[0] == "symbol" and f["kind"] == S.PC32 else w
    return [(n, b, [(f, resolve(f, w)) for f, w in fields], sizes) for n, b, fields in functions.values()]


def rebuild(image, plan, directory):
    sets, found = {}, {}
    starts = [int(a, 16) for a in plan["targets"]]
    for build in plan["builds"]:
        chosen = plan["sets"][build["set"]]
        if build["set"] not in sets:
            sets[build["set"]] = globals()[chosen["kind"] + "_set"](directory / build["set"], chosen.get("config", []))
        functions = drive(chosen["kind"], sets[build["set"]], build, directory / "driver")
        here = K.search(image, [(build["name"], f) for f in functions], starts)
        for start, row in here.items():
            if start not in found or row[0] < found[start][0]:
                found[start] = row
        print("%s: %d functions compiled, %d targets equal, %d so far" % (build["name"], len(functions), len(here), len(found)), flush=True)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rebuild", type=Path)
    parser.add_argument("--write", action="store_true")
    arguments = parser.parse_args()
    image, plan = S.Image(S.NODE.read_bytes()), json.loads((HERE / "plan.json").read_text())
    if arguments.rebuild:
        directory = arguments.rebuild.resolve()
        require(not directory.exists() or not any(sorted(directory.iterdir())), "the build directory must be new or empty")
        directory.mkdir(parents=True, exist_ok=True)
        records, data = K.make_records(image, rebuild(image, plan, directory))
        missing = sorted(set(plan["targets"]) - {hex(r["start"]) for r in records})
        print("%d of %d targets matched, missing: %s" % (len(records), len(plan["targets"]), missing))
        if arguments.write:
            (HERE / "bodies.bin").write_bytes(data)
            stored = dict(schema_version=1, target="node115", target_sha256=S.SHA, records=records)
            (HERE / "records.json").write_text(json.dumps(stored, separators=(",", ":")) + "\n")
        else:
            old, old_data = json.loads((HERE / "records.json").read_text())["records"], (HERE / "bodies.bin").read_bytes()
            cut = lambda r, d: (r["start"], d[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]])
            require([cut(r, data) for r in records] == [cut(r, old_data) for r in old], "the rebuild gives other bodies")
            print("rebuilt bodies equal the stored ones")
    K.replay(HERE, image)
    if arguments.write:
        K.write_shard(HERE, plan, image, json.loads((HERE / "records.json").read_text())["records"])


if __name__ == "__main__":
    main()
