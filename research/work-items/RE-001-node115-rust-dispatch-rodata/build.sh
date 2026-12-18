set -eu
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps"
out=${1:?pass a directory in work/}
mkdir -p "$out"
for i in 0 2 3 4 25 24 23 22 1 8; do
  case "$i" in
  0) p=RE-010-alt-action-deserializers/harness;;
  2) p=RE-011-alt-evm-decoders/harness;;
  3) p=RE-008-alt-exchange-book-records/harness;;
  4) p=RE-008-alt-oracle-hip3-template/harness;;
  25) p=RE-002-node115-elf-rmp-message-readers;;
  24) p=RE-002-node115-elf-rmp-action-readers;;
  23) p=RE-002-node115-elf-json-small-map;;
  22) p=RE-007-node115-dex-registry-identity-batch-9/harness;;
  1) p=RE-010-alt-action-serializers/harness;;
  8) p=RE-010-alt-trading-state-json-decoders/harness;;
  esac
  flags=()
  case "$i" in
  25|24|23) flags=(-- -Clinker=true);;
  esac
  command=build
  if [ "${#flags[@]}" -gt 0 ]; then command=rustc; fi
  cargo +1.95.0 "$command" --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path research/work-items/$p/Cargo.toml --target-dir "$out/b$i" -j5 "${flags[@]}" >"$out/build$i" 2>&1 || { tail -20 "$out/build$i"; exit 1; }
  tail -1 "$out/build$i"
done
p=RE-008-alt-spot-evm-outcome/harness
lib=$(realpath "$out"/b4/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc.a)
cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path research/work-items/$p/Cargo.toml --target-dir "$out/b5-linked" -j5 -p alt_state_decode_bin -- -C "link-arg=$lib" >"$out/linked5" 2>&1 || { tail -25 "$out/linked5"; exit 1; }
tail -1 "$out/linked5"
