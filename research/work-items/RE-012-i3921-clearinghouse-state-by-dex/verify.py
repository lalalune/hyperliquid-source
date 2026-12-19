"""Compare the rebuilt clearinghouseState reader with node 115 0x297bb50. Static; runs no node code.

The model is two rustc invocations (rlib with 8 codegen units, then a ThinLTO staticlib with 5), the same
shape as RE-012-info-open-query-115/build.sh. tikv-jemallocator comes from the locked offline cargo build of
RE-010-i3924-json-struct-variant-fields/harness.
"""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Object, Spec, main, require  # noqa: E402

DEPS = "research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml"
FLAGS = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["cargo", self.toolchain, "build", "--offline", "--locked", "--release", "-j5",
                 "--manifest-path", DEPS],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", h + "/state.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=5", "-C", "lto=thin",
                 "--crate-type=staticlib", "--extern", "tikv_jemallocator", "--extern", "state", h + "/top.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, lib, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    common = ["--out-dir", str(out), "-L", "dependency=%s" % deps]
    subprocess.run(lib + common, cwd=ROOT, check=True)
    top = [a.replace("tikv_jemallocator", "tikv_jemallocator=%s" % alloc) if a == "tikv_jemallocator" else
           "state=%s" % (out / "libstate.rlib") if a == "state" else a for a in top]
    subprocess.run(top + common, cwd=ROOT, check=True)
    names = subprocess.check_output(["ar", "t", "libtop.a"], cwd=out, text=True).split()
    members = [n for n in names if n.startswith("top.state.")]
    subprocess.run(["ar", "x", "libtop.a"] + members, cwd=out, check=True)
    for name in sorted(members):
        yield from Object((out / name).read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
READER = r"^_ZN5state19clearinghouse_state17h"
SPEC = RustcSpec(
    packet=HERE,
    package="state",
    targets=[(0x297BB50, READER)],
    anchors={r"^_rjem_sdallocx$": 0x64DF4A0, r"^lookup$": 0x64E6A68, r"^_Unwind_Resume$": 0x63F0A50},
    callers={0x297BB50: [0x2A46FA1, 0x2A47368]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
