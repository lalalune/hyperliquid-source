"""Compare the rebuilt reply destructor 0x29f09e0 with node 115 (relocation-qualified). Static; runs no node code.

The model is one executable built with six codegen units and thin LTO; the post-LTO objects are compared.
tikv-jemallocator comes from the locked offline cargo build of RE-010-i3924-json-struct-variant-fields/harness.
"""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Object, Spec, main, require  # noqa: E402

DEPS = "research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml"


class RustcSpec(Spec):
    @property
    def build(self):
        return [["cargo", self.toolchain, "build", "--offline", "--locked", "--release", "-j5",
                 "--manifest-path", DEPS],
                ["rustc", self.toolchain, "--edition=2024", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=6",
                 "-C", "lto=thin", "-C", "save-temps", "--crate-name=m", "--extern", "tikv_jemallocator",
                 str((HERE / "harness/drop.rs").relative_to(ROOT))]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    top = ["tikv_jemallocator=%s" % alloc if a == "tikv_jemallocator" else a for a in top]
    subprocess.run(top + ["--out-dir", str(out), "-L", "dependency=%s" % deps], cwd=ROOT, check=True)
    for path in sorted(out.glob("m.*.rcgu.o")):
        yield from Object(path.read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="m",
    targets=[(0x29F09E0, r"drop_in_place\$LT\$m\.\.Reply\$GT\$17h")],
    anchors={r"^_rjem_sdallocx$": 0x64DF4A0, r"^_Unwind_Resume$": 0x63F0A50,
             r"panic_in_cleanup$": 0x64DF4C0},
    callers={0x29F09E0: [0x2A390F8, 0x2A39110, 0x2A39128, 0x2A39137]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
