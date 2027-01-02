#!/usr/bin/env python3
"""harness.py DIR [BUILD...]: copies of seven committed harnesses with the names that #115 holds (names.tsv), and `cargo build` for each.

The harnesses stay as they are in their own packets. Every replacement must be found; a source that has changed since is refused.
Only objects are needed: nothing is linked or run, and the C allocator is not compiled. keep.sh stands in for the linker and copies the
objects to DIR/BUILD.objects. rustc 1.95.0, x86_64-unknown-linux-gnu, release profile of each harness (opt-level 3, thin LTO, overflow checks).
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
TRIPLE = "x86_64-unknown-linux-gnu"
# build: (harness folder, cargo arguments)
BUILDS = {
    "global-votes": ("RE-008-alt-global-votes/harness", []),
    "trading-state": ("RE-010-alt-trading-state-json-decoders/harness", []),
    "p05-second": ("RE-001-node115-vendored-p05-json-access/harness", ["--features", "second"]),
    "wave20": ("RE-005-node115-wave20-serde-core-census/harness", []),
    "info-api": ("RE-011-i3921-info-api-json-serializers-wave2-115", []),
    "rmp-fields": ("RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness", []),
    "json-b": ("RE-005-node115-wave20-serde-json-b-census/harness", []),
}
# Records of #115 for the generic visitors of the wave 20 harness. The field types have the layout of its generic records; `a` and `b` are names of ours.
RECORDS = """// Records of #115 with their real names. Their fields have the layout of the generic records above; `a` and `b` are names of ours.
#[derive(Deserialize)] pub struct Range<A, B> { a: A, b: B }
#[derive(Deserialize)] pub struct Ownership<A, B> { a: A, b: B }
#[derive(Deserialize)] pub struct ParentVaultState<A, B> { a: A, b: B }
#[derive(Deserialize)] pub struct UsdcNtlScaleSerde<A, B>(A, B);
"""
RUN = """    run!(raw; Range<L1<u64>, L1<String>>, Ownership<f64, L1<u64>>, ParentVaultState<L1<u64>, L1<u64>>, UsdcNtlScaleSerde<f64, L1<u64>>);
}
"""
# The generator of the wave 20 serde_json harness takes a name of #115 in place of the synthetic key of the same length, once per struct.
FIELDS = """NAMES = {len(n): n for n in (%s)}


def with_names(fields):
    seen = set()
    return [(NAMES[len(k)], t) if len(k) in NAMES and not (len(k) in seen or seen.add(len(k))) else (k, t) for k, t in fields]


"""


def need(ok, why):
    if not ok:
        raise SystemExit("harness: " + why)


def names():
    """{build: [(text in the harness, text in #115)]}"""
    out = {}
    for line in (HERE / "names.tsv").read_text().splitlines()[1:]:
        builds, old, new = line.split("\t")[:3]
        for b in builds.split(","):
            out.setdefault(b, []).append((old, new))
    return out


def replace(files, old, new, whole):
    n = 0
    for f in files:
        text = f.read_text()
        new_text, k = re.subn(r"\b%s\b" % re.escape(old), lambda _: new, text) if whole else (text.replace(old, new), text.count(old))
        if k:
            f.write_text(new_text)
        n += k
    need(n, "nothing to replace for " + old)


def stage(build, to):
    source = BUILDS[build][0]
    if to.exists():
        shutil.rmtree(to)
    shutil.copytree(ITEMS / source, to, ignore=shutil.ignore_patterns("*.json", "*.bin", "*.md", "*.sha256", "verify.py", "target", "__pycache__"))
    for f in sorted(to.rglob("Cargo.toml")):                    # vendored crates are named relative to the harness
        base = ITEMS / source / f.parent.relative_to(to)
        f.write_text(re.sub(r'path = "((?:\.\./)+(?:src|RE-)[^"]*)"', lambda m: 'path = "%s"' % (base / m[1]).resolve(), f.read_text()))
    rust, table = sorted(to.rglob("*.rs")), names()[build]
    if build == "wave20":
        lib = to / "lib_sc/src/lib.rs"
        text = lib.read_text().rstrip() + "\n"
        need(text.count("macro_rules! run {") == 1 and text.endswith("}\n"), "the wave 20 harness has changed")
        lib.write_text(text.replace("macro_rules! run {", RECORDS + "macro_rules! run {")[:-2] + RUN)
    elif build == "json-b":
        gen = to / "gen.py"
        text, at = gen.read_text(), "                    w('    #[derive(Serialize, Deserialize, Default)]')\n                    w(f'    pub struct U{gi:03d} {{')"
        need(text.count(at) == 1 and text.count("def split_fields(fields):") == 1, "the generator has changed")
        text = text.replace(at, "                    fields = with_names(fields)\n" + at)
        gen.write_text(text.replace("def split_fields(fields):", FIELDS % ", ".join(repr(new) for _, new in table) + "def split_fields(fields):"))
        subprocess.run([sys.executable, "-B", str(gen)], check=True)
    else:
        for old, new in table:
            replace(rust, old, new, re.fullmatch(r"\w+", old) is not None)


def compile_(build, to, out):
    target = to / "target"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0", KEEP=str(out),
               RUSTFLAGS="-C linker=%s --cap-lints allow --remap-path-prefix=%s=~" % (HERE / "keep.sh", Path.home()))
    subprocess.run(["cargo", "+1.95.0", "--config", 'target.%s.jemalloc.rustc-cfg=["prefixed"]' % TRIPLE, "build", "--release", "--offline", "--locked",
                    "--target", TRIPLE, "--manifest-path", str(to / "Cargo.toml"), *BUILDS[build][1]], env=env, check=True)
    shutil.rmtree(target)
    kept = sorted(out.iterdir())
    need(kept, build + ": no objects")
    print("%s: %d objects, %d bytes" % (build, len(kept), sum(f.stat().st_size for f in kept)), flush=True)


def main(argv):
    need(argv, __doc__)
    base = Path(argv[0]).resolve()
    base.mkdir(parents=True, exist_ok=True)
    for build in argv[1:] or BUILDS:
        stage(build, base / build)
        compile_(build, base / build, base / (build + ".objects"))


if __name__ == "__main__":
    main(sys.argv[1:])
