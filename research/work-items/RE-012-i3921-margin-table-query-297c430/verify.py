"""Compare the rebuilt margin-table query with node 115 0x297c430. Static; runs no node code.

The model is three rustc invocations: an error rlib, a state rlib with 8 codegen units, then an executable linked with -C lto=thin
(5 codegen units, -C save-temps) whose post-LTO objects for the rlib are compared. The executable link makes
the IterMut::next instance hidden, so it is called directly as in node 115; unresolved externals are ignored at
link time. tikv-jemallocator comes from the locked offline cargo build of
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
                ["rustc", self.toolchain] + FLAGS + ["--crate-type=rlib", h + "/err.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", "--extern", "err",
                 h + "/state.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=5", "-C", "lto=thin", "-C", "save-temps",
                 "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "--crate-type=bin", "--crate-name=m",
                 "--extern", "tikv_jemallocator", "--extern", "state", h + "/top.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, err, lib, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    common = ["--out-dir", str(out), "-L", "dependency=%s" % deps]
    subprocess.run(err + common, cwd=ROOT, check=True)
    lib = ["err=%s" % (out / "liberr.rlib") if a == "err" else a for a in lib]
    subprocess.run(lib + common, cwd=ROOT, check=True)
    top = [a.replace("tikv_jemallocator", "tikv_jemallocator=%s" % alloc) if a == "tikv_jemallocator" else
           "state=%s" % (out / "libstate.rlib") if a == "state" else a for a in top] + ["-L", str(out)]
    subprocess.run(top + common, cwd=ROOT, check=True)
    for path in sorted(out.glob("m.state.*.rcgu.o")):
        yield from Object(path.read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="state",
    targets=[(0x297C430, r"^_ZN5state12margin_table17h")],
    anchors={r"^_rjem_sdallocx$": 0x64DF4A0, r"^lookup$": 0x64E6A68, r"^resolve$": 0x64E6DC0, r"^view$": 0x64E6DC8,
             r"^_Unwind_Resume$": 0x63F0A50, r"_ZN5state6search17h": 0x4556C50},
    callers={0x297C430: [0x2A51EB3, 0x2A5227A]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
