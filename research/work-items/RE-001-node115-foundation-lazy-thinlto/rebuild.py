"""RE-001 #3906. Compare the four lazy entry methods after ThinLTO."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PR = HERE.with_name("RE-001-node115-l1map-lazy-constructors")
V = runpy.run_path(str(PR / "verify.py"))
require = V["require"]
RUST = "rustc 1.95.0 (59807616e 2026-04-14)"


def dependencies():
    manifest = HERE.with_name("RE-001-node115-foundation-calendar-parse") / "Cargo.toml"
    output = subprocess.check_output(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
         "--message-format=json", "--manifest-path", manifest],
        env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/pack-replay")), text=True)
    found = {}
    for row in map(json.loads, output.splitlines()):
        if row["reason"] != "compiler-artifact":
            continue
        name = row["target"]["name"]
        if name in ("node115_base", "tikv_jemallocator"):
            path, = [Path(p) for p in row["filenames"] if p.endswith(".rlib")]
            require(name not in found, "ambiguous library")
            if name == "tikv_jemallocator":
                require(row["package_id"].endswith("@0.6.0"), "jemalloc version")
            found[name] = path
    return found["node115_base"], found["tikv_jemallocator"]


def compile_object(out, libs, separate):
    base, jem = libs
    provider = (PR / "provider.rs").read_text(encoding="utf-8")
    if separate:
        provider = provider.replace("pub fn resolve", "#[inline(never)]\npub fn resolve")
    (out / "provider.rs").write_text(provider, encoding="utf-8")
    allocator = "#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n"
    roots = (PR / "roots.rs").read_text(encoding="utf-8")
    (out / "roots.rs").write_text(roots.replace("use node115_base", allocator + "use node115_base"), encoding="utf-8")
    opts = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Crelocation-model=pic", "-Ccodegen-units=1", "-Cembed-bitcode=yes", "-Csave-temps"]
    subprocess.run([*opts, "--crate-type=rlib", "provider.rs"], cwd=out, check=True)
    subprocess.run([*opts, "--crate-type=bin", "-Clto=thin", "--extern", f"node115_base={base}",
                    "--extern", "provider=libprovider.rlib", "--extern", f"tikv_jemallocator={jem}",
                    f"-Ldependency={base.parent}", "roots.rs"], cwd=out, check=True)
    obj, = out.glob("roots.roots.*rcgu.o")
    return obj


def compare(report, code):
    require(code == (PR / "rebuilt.bin").read_bytes(), "compiler bytes")
    baseline = json.loads((PR / "comparison.json").read_bytes())
    # Account for the two changed helper extents separately in all four comparisons.
    for row in baseline["records"]:
        for index, before, after in ((1, 2717, 2716), (2, 290, 294)):
            helper = row["bindings"][index]
            require(helper["local_size"] == before, "prior helper extent")
            helper["local_size"] = after
    require(report == baseline, "ThinLTO report")
    return dict(sha256=report["target_sha256"], compiler=RUST, source_sha256=V["sha"](code),
                records=[dict(start=r["start"], end=r["end"], comparison=r["comparison"],
                              bindings=r["bindings"]) for r in report["records"]])


def rebuild():
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUST,
            "compiler")
    libs = dependencies()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        control = compile_object(Path(tmp), libs, False)
        build = V["Build"](control.read_bytes())
        lengths = sorted(len(code) for name, (code, _) in build.functions.items()
                         if "14or_insert_with" in name)
        require(lengths == [259, 279], "inlined provider control")
    print("Default provider extents", lengths)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        report = compare(*V["verify"](compile_object(Path(tmp), libs, True)))
    report["control_lengths"] = lengths
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    result = rebuild()
    path = HERE / "records.json"
    if args.save:
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(result == json.loads(path.read_bytes()), "comparison drift")
    print(result["sha256"], result["compiler"], result["source_sha256"])
