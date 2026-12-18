set -eu
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps"
out=${1:?supply an empty build directory under work/}
mkdir -p "$out"
for i in 0 2 3; do
  case "$i" in
  0) p=RE-010-alt-action-deserializers;;
  2) p=RE-011-alt-evm-decoders;;
  3) p=RE-008-alt-exchange-book-records;;
  esac
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/$p/harness/Cargo.toml --target-dir "$out/b$i" -j4 >"$out/build$i" 2>&1 || { tail -25 "$out/build$i"; exit 1; }
  tail -1 "$out/build$i"
done
