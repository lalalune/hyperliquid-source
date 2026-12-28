#!/usr/bin/env bash
# Run from the repository root. Keep both unmodified padding controls.
set -euo pipefail
root=$(realpath "${1:?fresh output directory required}")
mkdir -p "$root"
export TMPDIR=$root
p=research/work-items
b=$p/RE-001-node115-foundation
dir=$(realpath "$p/RE-001-i3906-dec25-log-state-cguard")
out=$root/state
mkdir "$out" "$root/inputs"
(
cd "$out"
compile() { rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings "$@"; }
compile --crate-type=rlib --crate-name=jem_shim -Ccodegen-units=16 "$dir/harness/jem_shim.rs"
compile --crate-type=rlib --crate-name=crit -Ccodegen-units=2 -L "$out" --extern "jem_shim=$out/libjem_shim.rlib" "$dir/harness/crit.rs"
compile --crate-type=bin --crate-name=app -Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "$out" --extern "jem_shim=$out/libjem_shim.rlib" --extern "crit=$out/libcrit.rlib" "$dir/harness/main.rs"
)
bash "$p/RE-001-node115-liner-inputs/build.sh" "$root/inputs"
export TMPDIR=$root CARGO_TARGET_DIR=$root/deps
cargo +1.95.0 rustc -j4 --config "profile.release.package.node115-base.codegen-units=16" --bin error-probe --manifest-path "$b-time-errors/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
unset CARGO_TARGET_DIR
bash "$b-accumulator/build.sh" "$root/deps/release/deps" "$root/acc"
# The daily probes prepend the current directory to the dependency root.
rel=$(realpath --relative-to="$PWD" "$root")
bash "$b-daily-liner/open/build.sh" "$rel" "$rel/open" fresh
bash "$b-daily-liner/hourly/build.sh" "$rel" "$rel/hourly"
bash "$b-stream-period/build.sh" "$rel/period" "$rel/reg/release/deps"

# Retain an additional caller and a second owned-string parse. Both
# change FDE order without changing the two compared function bodies.
d=$root/reg/release/deps
g=$root/global-constants/release/deps
h=$root/node115-base/release/deps
out=$root/roots
mkdir -p "$out"
source=$b-daily-liner/open/driver.rs
flags=(-C opt-level=3 -C overflow-checks=yes --out-dir "$out" -L "dependency=$d" -C save-temps -C lto=thin -C linker=true)
sed '/^fn main() {/i #[inline(never)]\nfn open_stream(name: \&str) -> DailyLiner { open_daily(name) }\n
/black_box(open_daily/a\    black_box(open_stream as *const ());' "$source" >"$out/open.rs"
rustc +1.95.0 --edition=2024 --crate-name daily "${flags[@]}" -Ccodegen-units=16 -L "dependency=$g" -L "dependency=$h" \
  --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" --extern "chrono=$(echo "$h"/libchrono-*.rlib)" --extern "global_constants=$(echo "$g"/libglobal_constants-*.rlib)" --extern "backend=$root/open/libbackend.rlib" --remap-path-prefix="$out/open.rs=base/src/daily_liner.rs" "$out/open.rs"
sed '/^fn main() {/i #[inline(never)]\nfn seconds(setting: String) -> f64 { setting.parse().unwrap() }\n
/black_box(\&PERIOD)/a\    black_box(seconds as *const ());' "$b-stream-period/main.rs" >"$out/period.rs"
rustc +1.95.0 --crate-name driver --edition=2021 "${flags[@]}" -Ccodegen-units=1 --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/period.rs"
