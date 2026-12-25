#!/usr/bin/env bash
# Offline comparison links only. No produced executable is run.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=${1:?fresh directory for Rust compiler output}
mkdir "$out"
out=$(cd "$out" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 CARGO_TARGET_DIR="$out/target"
unset CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
prefix=/home/ubuntu/hl/code_Mainnet/z_vendor/chrono
rustc +1.95.0 -vV
cargo +1.95.0 --version
flags=()
for v in 38 41; do
  roots=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/chrono-0.4."$v")
  [[ ${#roots[@]} == 1 && -f "${roots[0]}/src/offset/utc.rs" ]]
  sha256sum "${roots[0]}/src/offset/utc.rs"
  flags+=("--remap-path-prefix=${roots[0]}=$prefix")
done
export RUSTFLAGS="${flags[*]}"
for v in 38 41; do
  top="$out/$v"
  mkdir -p "$top/items"
  case "${2:-full}" in
    full) cp "$packet/probe.rs" "$top";;
    compact) sed '/parse_from_rfc3339/d' "$packet/probe.rs" > "$top/probe.rs";;
    *) exit 2;;
  esac
  sed "s/=0.4.38/=0.4.$v/" "$packet/Cargo.toml" >"$top/Cargo.toml"
  cp "$packet/chrono$v.lock" "$top/Cargo.lock"
  cargo +1.95.0 rustc -j1 --offline --locked --release --manifest-path "$top/Cargo.toml" -- \
    -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$top/map"
  cp "$CARGO_TARGET_DIR/release/clock-comparison" "$top/probe"
  grep -E '\.(chrono|std|core)-.*\.rcgu.o.rcgu.o:' "$top/map" |
    awk '{print $5}' | cut -d: -f1 | sort -u > "$top/sources"
  while read -r path; do cp "$path" "$top/items/"; done < "$top/sources"
  (cd "$top"; sha256sum Cargo.lock probe; nm -S probe | grep -E '8Timespec(3now|12sub_timespec)|3Utc3now')
done
