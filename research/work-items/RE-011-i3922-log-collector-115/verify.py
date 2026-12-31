"""Run offline from the repository root. See README for inputs and scope."""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil

from audit import Unit, inspect, unwind, uw
import build
from build import HERE
import trace_collector as trace

need = uw.require
FILES = (
    "Cargo.lock", "README.md", "audit.py", "build.py", "cases.rs", "collector.rs",
    "header.rs", "helpers.tsv", "objects.py", "offline.log", "trace_collector.py", "unwind.py", "verify.py",
)


def manifest():
    rows = "".join(f"{sha256((HERE / name).read_bytes()).hexdigest()}  {name}\n" for name in FILES)
    need((HERE / "MANIFEST.sha256").read_bytes() == rows.encode(), "collector evidence manifest")


def test_controls(folder):
    # Keep the positive source and outputs in place. Give each control its own bin source.
    positive = (folder / "collector.rs").read_text()
    spec = (folder / "Cargo.toml").read_text()
    mutations = [
        ("base cost", ".saturating_add(256)", ".saturating_add(255)"),
        ("topic cost", ".saturating_mul(66)", ".saturating_mul(65)"),
        ("index", "index.saturating_add(1)", "index.saturating_add(2)"),
        ("no cached transaction", "if tx_hash.is_none()", "if true"),
        ("omit missing tx", "out.push(Log {", "if tx_hash.is_none() { continue; }\n                out.push(Log {"),
    ]
    for i, (label, old, new) in enumerate(mutations):
        changed = build.replace_once(positive, old, new)
        path = folder / f"control{i}"
        path.mkdir()
        (path / "collector.rs").write_text(changed)
        (path / "Cargo.toml").write_text(spec)
        for name in ("header.rs", "cases.rs", "types.rs", "Cargo.lock", "calls.jsonl", "scan_vectors.jsonl"):
            shutil.copyfile(folder / name, path / name)
        result = build.cargo(path, "test", "--", "cases::per_block_results", "--exact",
                             target=folder / "controls", capture=True)
        need(result.returncode == 101 and b"test cases::per_block_results ... FAILED" in result.stdout
             and b"assertion " in result.stdout and b"0 passed; 1 failed" in result.stdout,
             "control did not fail the replay: " + label)
        print("rejected", label, flush=True)


def run(folder, controls):
    if not __debug__:
        raise ValueError("the underlying scan requires assertions")
    manifest()
    build.stage(folder)
    build.cargo(folder, "rustc", "--", "-Csave-temps")
    paths = (folder / "target/release/deps").glob("collector-*.collector.*.rcgu.o")
    unit = Unit(paths)
    img = uw.load_target()
    report = inspect(unit, img)
    need(report == (HERE / "helpers.tsv").read_bytes(), "helper report")
    print("15 linked helper comparisons", sha256(report).hexdigest())
    native = unwind.target(trace.x.load_image(expected=trace.TARGET), img.frame(unwind.ROOT))
    compiled = unwind.compiled(unit)
    need(native == compiled and len(native) == 41, "cleanup traces")
    try:
        unwind.compiled(unit, switch=True)
    except (ValueError, trace.x.Halt) as error:
        need("cleanup" in str(error) or "read outside every mapping" in str(error), "wrong negative")
    else:
        raise ValueError("swapped pads accepted")
    print("41 cleanup cases, swapped landing pads rejected")
    data = trace.render()
    need(sha256(data).hexdigest() == "63d8a29b9fc8d56629a7eca3b634fd3eb328df99305b44c996231e86f2dad101",
         "collector events")
    (folder / "calls.jsonl").write_bytes(data)
    shutil.copyfile(trace.SCAN / "scan_vectors.jsonl", folder / "scan_vectors.jsonl")
    build.cargo(folder, "test")
    if controls:
        test_controls(folder)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, help="a new directory in a writable offline workspace")
    ap.add_argument("--controls", action="store_true", help="compile and run the five altered Rust models")
    args = ap.parse_args()
    run(args.out.resolve(), args.controls)
