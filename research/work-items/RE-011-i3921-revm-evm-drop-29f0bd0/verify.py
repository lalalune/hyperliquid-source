"""Compare drop_in_place of a revm-context 41.0.0 Evm (HyperEVM shape) with node 115 0x29f0bd0. Static; runs no node code.

The harness (harness/) is the published revm-context 41.0.0 / revm-handler 41.0.0 with the same optional features as
RE-011-i3921-revm-host-sstore-2977910, built WITHOUT harness/sg.sh (no share-generics) and with -C codegen-units=2:
cargo +1.95.0 rustc --release --offline --locked --bin re11_host_sstore_115 -- -C save-temps -C codegen-units=2.
The body compared is de::drop_evm, whose only statement is core::ptr::drop_in_place::<HlEvm>; the drop glue is
inlined into it, so its code is the drop glue. The post-ThinLTO objects are compared.
"""
from pathlib import Path
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import Object, Spec, main, require  # noqa: E402

BIN = "re11_host_sstore_115"


class WrappedSpec(Spec):
    @property
    def build(self):
        return ["cargo", self.toolchain, "rustc", "--release", "--offline", "--locked", "--quiet", "--bin", BIN,
                "--", "-C", "save-temps", "-C", "codegen-units=2"]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(sorted(target_dir.iterdir())), "the build directory must be empty")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP"):
        env.pop(key, None)
    subprocess.run(spec.build, cwd=HERE / "harness", env=env, check=True)
    for path in sorted((target_dir / "release/deps").glob(BIN + "-*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            yield from Object(raw).functions()


rebuild_match.compile_functions = compile_functions
DROP = r"2de8drop_evm"
SPEC = WrappedSpec(
    packet=HERE,
    package=BIN,
    targets=[(0x29F0BD0, DROP)],
    callers=dict([(0x29F0BD0, [0x296403C, 0x2967518])]),
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
