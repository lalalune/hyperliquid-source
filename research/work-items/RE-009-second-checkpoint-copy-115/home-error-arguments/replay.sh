set -eu
q=$(dirname "$0")
out=work/home3910build
mkdir -p "$out"
rustc -Vv
cargo -V
readelf --version | head -1
python3 -V
for n in 1 2; do
    manifest="$q/../home-error-cleanup/Cargo.toml"
    cargo clean --release --manifest-path "$manifest" --target-dir "$out" --offline -p home-error-cleanup >&2
    cargo rustc --offline --locked --release -j 4 --manifest-path "$manifest" \
        --target-dir "$out" -- -C link-arg=-Wl,--emit-relocs -C llvm-args=-inline-cold-callsite-threshold=120
    python3 -B "$q/compare.py" "$out/release/home-error-cleanup" >"$out/args-$n"
done
diff "$out/args-1" "$out/args-2"
cat "$out/args-1"
