"""Compare the rebuilt pair collector 0x2371da0 with node 115 (relocation-qualified). Static; runs no node code.

The model is one executable built with sixteen codegen units and thin LTO; the post-LTO objects are compared.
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
                ["rustc", self.toolchain, "--edition=2024", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
                 "-C", "lto=thin", "-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "--crate-name=pairs", "--extern", "tikv_jemallocator",
                 str((HERE / "harness/pairs.rs").relative_to(ROOT))]]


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
    for path in sorted(out.glob("pairs.*.rcgu.o")):
        yield from Object(path.read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="pairs",
    targets=[(0x2371DA0, r"from_iter17h")],
    anchors={r"^_rjem_malloc$": 0x64DF480, r"^memcpy$": 0x64DF508, r"^_Unwind_Resume$": 0x63F0A50,
             r"handle_error$": 0x64DF498, r"drop_in_place\$LT\$pairs\.\.Out\$GT\$17h": 0x22FE8A0,
             r"do_reserve_and_handle17h": 0x231E050},
    callers={0x2371DA0: [0x2B91E03]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
