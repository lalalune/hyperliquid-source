set -eu
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps"
out=${1:?}
mkdir -p "$out"
for i in 21 19 20 10 18 26; do
 case "$i" in
 21) p=RE-002-node115-deps-wave-requests;;
 19) p=RE-002-node115-deps-wave-content;;
 20) p=RE-002-node115-deps-wave-operations;;
 10) p=RE-002-i3929-h2-tracing-log-census/harness;;
 18) p=RE-015-node115-constants-cgu-order/harness;;
 26) p=RE-002-node115-rmp-serde-any-num-census/harness;;
 esac
 m=research/work-items/$p/Cargo.toml
 cargo +1.95.0 fetch --target x86_64-unknown-linux-gnu --locked --manifest-path "$m" >"$out/fetch$i" 2>&1 || { tail -4 "$out/fetch$i"; exit 1; }
 cargo +1.95.0 build --target x86_64-unknown-linux-gnu --release --locked --offline --manifest-path "$m" --target-dir "$out/b$i" -j5 >"$out/build$i" 2>&1 || { tail -4 "$out/build$i"; exit 1; }
 echo "$i"; tail -1 "$out/build$i"
done
