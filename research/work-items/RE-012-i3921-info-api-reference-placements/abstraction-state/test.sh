set -eu
export CARGO_TARGET_DIR=$PWD/work/info-abstraction RUSTUP_TOOLCHAIN=1.95.0
p=$(dirname "$0")
bash "$p/../abstraction-queries/test.sh" | diff - "$p/../abstraction-queries/offline.log"
for mode in debug release; do
  opts=()
  if [[ $mode == release ]]; then opts+=(--release); fi
  cargo build -q --locked --offline --manifest-path src/info-api/Cargo.toml "${opts[@]}"
  d=$CARGO_TARGET_DIR/$mode
  rustc --edition=2021 "$p/cases.rs" -L dependency="$d/deps" --extern info_api="$d/libinfo_api.rlib" --extern global_constants="$(echo "$d"/deps/libglobal_constants-*.rlib)" -o "$d/cases"
done
python3 -B "$p/replay.py"
