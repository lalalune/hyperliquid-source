"""Compare three rebuilt Vec::from_iter row collectors with node 115 (relocation-qualified). Static; runs no node code.

Each collector is one executable built with two codegen units and thin LTO; the post-LTO objects are compared.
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
CRATES = ("sub_accounts", "sub_accounts2", "dex_rows")


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["cargo", self.toolchain, "build", "--offline", "--locked", "--release", "-j5",
                 "--manifest-path", DEPS]] + [
                ["rustc", self.toolchain, "--edition=2024", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=2",
                 "-C", "lto=thin", "-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all",
                 "--crate-name=" + name, "--extern", "tikv_jemallocator", "%s/%s.rs" % (h, name)] for name in CRATES]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    cargo, *programs = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    running = []
    for name, command in zip(CRATES, programs):
        out = target_dir / name
        out.mkdir()
        command = ["tikv_jemallocator=%s" % alloc if a == "tikv_jemallocator" else a for a in command]
        running.append(subprocess.Popen(command + ["--out-dir", str(out), "-L", "dependency=%s" % deps], cwd=ROOT))
    codes = [p.wait() for p in running]
    require(not any(codes), "rustc failed")
    for name in CRATES:
        for path in sorted((target_dir / name).glob(name + ".*.rcgu.o")):
            yield from Object(path.read_bytes()).functions()


rebuild_match.compile_functions = compile_functions
FROM_ITER = r"SpecFromIterNested\$LT\$T\$C\$I\$GT\$\$GT\$9from_iter17h"
SPEC = RustcSpec(
    packet=HERE,
    package="sub_accounts",
    targets=[(0x234E4A0, FROM_ITER), (0x236BE20, FROM_ITER), (0x2380F50, FROM_ITER)],
    anchors={r"^_rjem_malloc$": 0x64DF480, r"^memcpy$": 0x64DF508, r"^_Unwind_Resume$": 0x63F0A50,
             r"handle_error$": 0x64DF498, r"panic_in_cleanup$": 0x64DF4C0,
             r"12sub_accounts5build17h": 0x2CFA630, r"13sub_accounts25build17h": 0x2CFA800,
             r"8dex_rows5build17h": 0x2B80E80},
    callers={0x234E4A0: [0x297ADA8], 0x236BE20: [0x2A35F5C, 0x2A360AA], 0x2380F50: [0x2A39361, 0x2A39831]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
