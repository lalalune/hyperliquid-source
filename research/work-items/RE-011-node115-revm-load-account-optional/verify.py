"""Compare revm-context 41.0.0 JournalInner::load_account_optional with node 115 0x5463860 and 0x2971760. Static; runs no node code.

The harness (harness/) builds the published revm-context 41.0.0 (optional_block_gas_limit, optional_eip3607,
optional_no_base_fee features) with rustc 1.95.0, ThinLTO, opt-level 3, and NO -Zshare-generics. The upstream
crate harness/up instantiates JournalInner::load_account_mut_optional (#[inline(never)], so rustc shares that
instance with downstream crates even without share-generics) and defines the stand-in database up::Db.
OnceLock::initialize (#[cold], not #[inline(never)]) is not shared: each crate makes its own copy and calls it
directly, as node 115 does. The binary crate holds the copy whose flags are constants (load_code = true,
skip_cold_load = false; 0x5463860, 275 B); harness/dn holds a copy with runtime flags (0x2971760, 296 B).
The build is cargo +1.95.0 rustc --release --offline --locked --bin BIN -- -C save-temps; the post-ThinLTO
objects are compared.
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


class BinSpec(Spec):
    @property
    def build(self):
        return ["cargo", self.toolchain, "rustc", "--release", "--offline", "--locked", "--quiet", "--bin", BIN,
                "--", "-C", "save-temps"]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(sorted(target_dir.iterdir())), "the build directory must be empty")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_INCREMENTAL="0")
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(key, None)
    subprocess.run(spec.build, cwd=HERE / "harness", env=env, check=True)
    for path in sorted((target_dir / "release/deps").glob(BIN + "-*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            yield from Object(raw).functions()


rebuild_match.compile_functions = compile_functions
LOAD = r"JournalInner.*load_account_optional"
SPEC = BinSpec(
    packet=HERE,
    package=BIN,
    targets=[(0x2971760, LOAD), (0x5463860, LOAD)],
    callers={0x2971760: [0x29911A7, 0x29A2E70, 0x29A2EDA], 0x5463860: [0x54659F9, 0x5465A5A]},
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
