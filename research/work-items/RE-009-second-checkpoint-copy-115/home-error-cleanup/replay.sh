set -eu
q=$(dirname "$0")
out=work/home3910build
exe=$out/release/home-error-cleanup
mkdir -p "$out"
rustc -Vv
cargo -V
readelf --version |head -1
python3 -V
build() {
    cargo rustc --offline --locked --release -j 4 --manifest-path "$q/Cargo.toml" \
        --target-dir "$out" -- -C link-arg=-Wl,--emit-relocs "$@"
}
build
echo 'ThinLTO control without inlining adjustment'
nm -S "$exe" |grep 'drop_in_place.*io..error..Error'
for n in 1 2; do
    cargo clean --release --manifest-path "$q/Cargo.toml" --target-dir "$out" --offline -p home-error-cleanup >&2
    build -C llvm-args=-inline-cold-callsite-threshold=120
    python3 -B "$q/compare.py" "$exe" >"$out/$n"
done
diff "$out/1" "$out/2"
cat "$out/1"
