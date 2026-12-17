set -euo pipefail
export CARGO_TARGET_DIR=$PWD/work/info-vault RUSTUP_TOOLCHAIN=1.95.0
p=$(dirname "$0")
rustc -V
python3 -V
sha256sum artifacts/node/115/hl-node src/info-api/src/{handler.rs,response/vault_summaries.rs}
for mode in debug release; do
  opts=()
  if [[ $mode == release ]]; then opts+=(--release); fi
  echo "$mode"
  cargo build -q --locked --offline --manifest-path src/info-api/Cargo.toml "${opts[@]}"
  d=$CARGO_TARGET_DIR/$mode
  for name in probe cases; do
    rustc --edition=2021 "$p/$name.rs" -L dependency="$d/deps" --extern info_api="$d/libinfo_api.rlib" -o "$d/$name"
  done
  "$d/probe"
  python3 "$p/check.py" "$d/cases"
done
