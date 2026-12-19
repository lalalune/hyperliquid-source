"""Compare the rebuilt borrowLendUserState reply builder with node 115 0x2f0eeb0. Static; runs no node code.

The model is two rustc invocations: an rlib with 8 codegen units, then an executable linked with -C lto=thin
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
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", h + "/state.rs"],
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
    targets=[(0x2F0EEB0, r"^borrow_lend_reply$")],
    anchors={r"^positions$": 0x64E6498, r"_ZN5state6margin7summary17h": 0x369D2C0,
             r"FromIterator.*9from_iter17h": 0x2EED480},
    callers={0x2F0EEB0: []},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
