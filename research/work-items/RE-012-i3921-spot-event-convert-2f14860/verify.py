"""Compare the rebuilt spot event conversion with node 115 0x2f14860 (unmatched same-extent candidate). Static; runs no node code.

The model is two rustc invocations: an rlib with 8 codegen units, then an executable linked with -C lto=thin
(5 codegen units, -C save-temps) whose post-LTO objects for the rlib are compared. The executable link makes
the IterMut::next instance hidden, so it is called directly as in node 115; unresolved externals are ignored at
link time. chrono 0.4.38 and tikv-jemallocator 0.6.0 come from the locked offline cargo build of
harness/Cargo.toml (vendored sources in the repository). The model source is harness/src/spot_meta.rs.
"""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Object, Spec, main, require  # noqa: E402

DEPS = str((HERE / "harness/Cargo.toml").relative_to(ROOT))
FLAGS = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["cargo", self.toolchain, "build", "--offline", "--locked", "--release", "-j5",
                 "--manifest-path", DEPS],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", "--crate-name=state",
                                                "--extern", "chrono", h + "/src/spot_meta.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=5", "-C", "lto=thin", "-C", "save-temps",
                 "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "--crate-type=bin", "--crate-name=m",
                 "--extern", "tikv_jemallocator", "--extern", "state", h + "/top.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, lib, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    common = ["--out-dir", str(out), "-L", "dependency=%s" % deps]
    chrono, = deps.glob("libchrono-*.rlib")
    lib = ["chrono=%s" % chrono if a == "chrono" else a for a in lib]
    subprocess.run(lib + common, cwd=ROOT, check=True)
    top = [a.replace("tikv_jemallocator", "tikv_jemallocator=%s" % alloc) if a == "tikv_jemallocator" else
           "state=%s" % (out / "libstate.rlib") if a == "state" else a for a in top]
    subprocess.run(top + common, cwd=ROOT, check=True)
    for path in sorted(out.glob("m.state.*.rcgu.o")):
        yield from Object(path.read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="state",
    targets=[(0x2F14860, r"^record_from$")],
    anchors={r"^_rjem_sdallocx$": 0x64DF4A0, r"^_Unwind_Resume$": 0x63F0A50},
    callers={0x2F14860: []},
    unmatched=(0x2F14860,),
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
