"""Compare revm-context 41.0.0 Host::sstore_skip_cold_load with node 115 0x2977910 and 0x2977cd0. Static; runs no node code.

The harness (harness/) is the published revm-context 41.0.0 with the optional_block_gas_limit, optional_eip3607
and optional_no_base_fee features (journal at Context +0x270), a 24-byte lazy local context, and a small
upstream crate (harness/up) that instantiates JournaledAccount::sload_concrete_error and RawVec::grow_one
for JournalEntry. harness/sg.sh passes -Zshare-generics=yes to that crate and to the binary only
(RUSTC_BOOTSTRAP=1), so the binary calls those two instances through the GOT, as node 115 does. The build is
cargo +1.95.0 rustc --release --offline --locked -- -C save-temps; the post-ThinLTO objects are compared.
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
                "--", "-C", "save-temps"]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(sorted(target_dir.iterdir())), "the build directory must be empty")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTC_BOOTSTRAP="1",
               RUSTC_WRAPPER=str(HERE / "harness/sg.sh"))
    env.pop("RUSTFLAGS", None)
    subprocess.run(spec.build, cwd=HERE / "harness", env=env, check=True)
    for path in sorted((target_dir / "release/deps").glob(BIN + "-*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            yield from Object(raw).functions()


rebuild_match.compile_functions = compile_functions
HOST = r"Host21sstore_skip_cold_load"
SPEC = WrappedSpec(
    packet=HERE,
    package=BIN,
    targets=[(0x2977910, HOST), (0x2977CD0, HOST)],
    callers={0x2977910: [0x2994A8E, 0x2994ADA], 0x2977CD0: [0x299458E, 0x29945DA]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
