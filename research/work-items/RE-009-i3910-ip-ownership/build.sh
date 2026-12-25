#!/usr/bin/env bash
# Post-ThinLTO x86-64 ET_REL files only. No link, no target execution.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$here/../../.."}" && pwd)
mkdir "${1:?pass a new scratch directory, optionally followed by the repository root}"
build=$(cd "$1" && pwd)
cd "$build"
export CARGO_HOME="$build/cache" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
"$RUSTC" -Vv
target=x86_64-unknown-linux-gnu
rustup run 1.95.0 cargo build --offline --locked --release --target "$target" \
  -p thiserror --lib --target-dir "$build/deps" \
  --manifest-path "$root/research/work-items/RE-008-i3911-consensus-error-display/Cargo.toml"
flags=(--target "$target" --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16)
"$RUSTC" "${flags[@]}" --crate-type rlib "$here/accounts.rs" -o libaccounts.rlib
deps="deps/$target/release/deps"
errors=("$deps"/libthiserror-*.rlib)
[[ ${#errors[@]} -eq 1 && -f ${errors[0]} ]]
for mode in typed bare flat; do
  echo "Compiling $mode"
  mkdir "$mode"
  cfg=()
  if [[ "$mode" != typed ]]; then cfg=(--cfg "$mode"); fi
  "$RUSTC" "${flags[@]}" ${cfg[@]+"${cfg[@]}"} -Clto=thin -Clinker=/usr/bin/true -Csave-temps \
    --crate-name model --extern accounts=libaccounts.rlib --extern thiserror="${errors[0]}" \
    -L dependency=deps/release/deps -L dependency="$deps" --out-dir "$mode" "$here/model.rs"
done
