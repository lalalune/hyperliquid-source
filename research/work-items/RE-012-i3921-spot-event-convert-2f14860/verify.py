"""Compare the rebuilt spot event conversion with node 115 0x2f14860. Static; runs no node code.

The model is two rustc invocations: an rlib with 8 codegen units, then an executable with -C lto=thin
(5 codegen units, -C save-temps) whose post-LTO objects for the rlib are compared. Nothing is linked: the
linker is the command "true". chrono 0.4.38 comes from the locked offline cargo build of harness/Cargo.toml
(vendored source in the repository); harness/jemalloc.rs is the allocator interface. The model source is
harness/src/spot_meta.rs. The rebuild also compares the constructor 0x2f145c0, which shares the Event layout
and whose window is in RE-012-i3921-spot-event-record-2f145c0. rustc runs on any host that has the target
x86_64-unknown-linux-gnu installed.
"""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Node, Object, Spec, main, other_differences, require  # noqa: E402

DEPS = str((HERE / "harness/Cargo.toml").relative_to(ROOT))
TRIPLE = "x86_64-unknown-linux-gnu"
CONSTRUCTOR = (0x2F145C0, "spot_event")
FLAGS = ["--target", TRIPLE, "--edition=2021", "-O", "-C", "overflow-checks=yes"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["cargo", self.toolchain, "build", "-q", "-p", "chrono", "--offline", "--locked", "--release", "-j4", "--target", TRIPLE,
                 "--manifest-path", DEPS],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", "--crate-name=state",
                                                "--extern", "chrono", h + "/src/spot_meta.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=5", "-C", "lto=thin", "-C", "save-temps",
                 "-C", "linker=true", "--crate-type=bin", "--crate-name=m",
                 "--extern", "state", h + "/top.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, lib, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps" / TRIPLE / "release/deps"
    common = ["--out-dir", str(out), "-L", "dependency=%s" % deps]
    chrono, = deps.glob("libchrono-*.rlib")
    lib = ["chrono=%s" % chrono if a == "chrono" else a for a in lib]
    subprocess.run(lib + common, cwd=ROOT, check=True)
    top = ["state=%s" % (out / "libstate.rlib") if a == "state" else a for a in top]
    subprocess.run(top + common, cwd=ROOT, check=True)
    found = [f for path in sorted(out.glob("m.state.*.rcgu.o")) for f in Object(path.read_bytes()).functions()]
    start, symbol = CONSTRUCTOR
    (code, relocations), = [(c, r) for name, c, r in found if name == symbol]
    node = Node()
    want = node.read(start, node.fdes[start] - start)
    require(len(code) == len(want) and not other_differences(code, want, relocations), "constructor differs")
    print("constructor %#x: %d B, 0 bytes differ outside relocations" % (start, len(code)))
    return found


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="state",
    targets=[(0x2F14860, r"^record_from$")],
    anchors={r"^_rjem_sdallocx$": 0x64DF4A0, r"^_Unwind_Resume$": 0x63F0A50},
    callers={0x2F14860: []},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
